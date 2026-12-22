"""Normalized alert schema.

Contract (plan.md section 4): id, ts, source, rule, host, user, src_ip, dst_ip,
hashes, raw.

SECURITY: every field on this model originates from a log, a SIEM or a replayed
dataset. It is UNTRUSTED DATA. It is never an instruction to the agent. ``raw``
in particular is an opaque bag of source fields and must never be interpolated
into a system prompt - see ``triage.untrusted``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

# MITRE ATT&CK technique id, e.g. T1566 or T1566.001
TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
_HASH_LENGTHS_BY_NAME = {name: length for length, name in _HASH_LENGTHS.items()}


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self.value]

    # str defines all four comparisons, so overriding only __lt__ would leave
    # `HIGH > LOW` silently comparing the strings. Define the whole set.
    def __lt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank < other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank <= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank > other.rank
        return NotImplemented

    def __ge__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented


class IndicatorType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


class Indicator(BaseModel):
    """An enrichable observable pulled out of an alert (milestone 2 input)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: IndicatorType
    value: str


def stable_alert_id(source: str, raw: Mapping[str, Any]) -> str:
    """Deterministic id for a raw source event.

    Idempotency of the whole ingest path rests on this: replaying the same
    event always produces the same id, so OpenSearch rejects the duplicate.
    """
    payload = json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(f"{source}\x00{payload}".encode()).hexdigest()
    return f"{source}-{digest[:16]}"


def classify_hash(value: str) -> IndicatorType | None:
    """Return the hash type for a hex digest, or None if it is not one."""
    candidate = value.strip().lower()
    if not re.fullmatch(r"[0-9a-f]+", candidate or "x"):
        return None
    name = _HASH_LENGTHS.get(len(candidate))
    return IndicatorType(name) if name else None


def _coerce_ip(value: str | None) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    # Raises ValueError for anything that is not an address - deliberate, a
    # malformed address is a normalization bug we want to see, not swallow.
    return str(ipaddress.ip_address(text))


class Alert(BaseModel):
    """A normalized security alert. One document in the ``alerts`` index."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    ts: datetime
    source: str = Field(min_length=1, description="Sensor or product: sysmon, zeek, okta...")
    rule: str = Field(min_length=1, description="Detection rule name")
    rule_id: str | None = None
    severity: Severity = Severity.MEDIUM
    message: str = ""

    host: str | None = None
    user: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    domain: str | None = None
    hashes: dict[str, str] = Field(default_factory=dict)
    mitre_techniques: list[str] = Field(default_factory=list)

    raw: dict[str, Any] = Field(
        default_factory=dict,
        description="UNTRUSTED original source event. Never goes into a prompt.",
    )

    @field_validator("ts")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _validate_ip(cls, value: str | None) -> str | None:
        return _coerce_ip(value)

    @field_validator("host", "user", "domain")
    @classmethod
    def _blank_to_none(cls, value: str | None) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    @field_validator("hashes")
    @classmethod
    def _normalize_hashes(cls, value: dict[str, str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for key, raw_digest in value.items():
            digest = str(raw_digest).strip().lower()
            if not digest:
                continue
            name = str(key).strip().lower()
            # A digest under a known name must be the right length and hex.
            # Letting a malformed one through produces an indicator that no
            # intel source can look up, which then reads as "no data" rather
            # than "we never asked" - so reject it and quarantine the alert.
            expected = _HASH_LENGTHS_BY_NAME.get(name)
            if expected is not None:
                if len(digest) != expected:
                    raise ValueError(
                        f"{name} digest must be {expected} hex chars, got {len(digest)}"
                    )
                if not re.fullmatch(r"[0-9a-f]+", digest):
                    raise ValueError(f"{name} digest is not hexadecimal: {digest!r}")
            out[name] = digest
        return out

    @field_validator("mitre_techniques")
    @classmethod
    def _validate_techniques(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            text = str(item).strip().upper()
            if not TECHNIQUE_RE.match(text):
                raise ValueError(f"not a MITRE ATT&CK technique id: {item!r}")
            if text not in cleaned:
                cleaned.append(text)
        return cleaned

    def indicators(self) -> list[Indicator]:
        """Observables to enrich, de-duplicated, in a stable order."""
        found: list[Indicator] = []
        seen: set[tuple[str, str]] = set()

        def add(kind: IndicatorType, value: str | None) -> None:
            if not value:
                return
            key = (kind.value, value)
            if key in seen:
                return
            seen.add(key)
            found.append(Indicator(type=kind, value=value))

        for ip in (self.src_ip, self.dst_ip):
            if ip and not _is_private(ip):
                add(IndicatorType.IP, ip)
        add(IndicatorType.DOMAIN, self.domain)
        for name, digest in sorted(self.hashes.items()):
            kind = classify_hash(digest)
            if kind is not None:
                add(kind, digest)
            elif name in {"md5", "sha1", "sha256"}:
                add(IndicatorType(name), digest)
        return found

    def entity_keys(self) -> set[str]:
        """Correlation keys (milestone 3): typed entity identifiers."""
        keys: set[str] = set()
        if self.host:
            keys.add(f"host:{self.host.lower()}")
        if self.user:
            keys.add(f"user:{self.user.lower()}")
        for ip in (self.src_ip, self.dst_ip):
            if ip and not _is_private(ip):
                keys.add(f"ip:{ip}")
        if self.domain:
            keys.add(f"domain:{self.domain.lower()}")
        for digest in self.hashes.values():
            keys.add(f"hash:{digest}")
        return keys


def _is_private(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local
