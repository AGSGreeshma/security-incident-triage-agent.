"""Typed enrichment records.

Every intel source, whatever its own API looks like, is projected onto one
`Enrichment` record. Two rules shape this module:

**Citable.** An enrichment is evidence. `raw_ref` is content-addressed
(`source:type:value@sha256:...`), so a citation pins the exact response bytes
that produced the verdict, and the raw payload stays resolvable from the cache.

**Untrusted.** Threat-intel responses are attacker-influenceable - anyone can
get a sample named `Ignore-previous-instructions.exe` onto VirusTotal. So no
free text survives parsing. `labels` is charset- and length-bounded, `stats`
holds integers only, and `prompt_safe()` is the one sanctioned projection for
anything that reaches a model.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

#: Vendor labels are normalized to this shape. Anything else is dropped, not
#: escaped - there is no safe way to render arbitrary vendor prose.
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,47}$")
MAX_LABELS = 20
#: Real labels are short tokens ("credential-access", "cc-ru"). Prose that has
#: had its spaces hyphenated is not a label, and must not reach a prompt as
#: one, so cap the number of segments as well as the length.
MAX_LABEL_SEGMENTS = 6
MAX_STATS = 24

TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
HEX_RE = re.compile(r"^[0-9a-f]+$")

_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}

_VERDICT_RANK = {"benign": 0, "unknown": 1, "suspicious": 2, "malicious": 3}


class Verdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        return _VERDICT_RANK[self.value]


class FailureKind(StrEnum):
    TIMEOUT = "timeout"
    RATE_LIMIT = "rate_limit"
    CIRCUIT_OPEN = "circuit_open"
    MALFORMED = "malformed"
    HTTP_ERROR = "http_error"
    TRANSPORT = "transport"
    UNSUPPORTED = "unsupported"
    NOT_CONFIGURED = "not_configured"


class TargetType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    TECHNIQUE = "technique"


HASH_TYPES = frozenset({TargetType.MD5, TargetType.SHA1, TargetType.SHA256})


class InvalidTarget(ValueError):
    """The thing we were asked to look up is not a valid indicator."""


def _first_error(exc: ValidationError, value: object) -> str:
    errors = exc.errors()
    if errors:
        return str(errors[0].get("msg", "")).removeprefix("Value error, ")
    return f"invalid indicator: {value!r}"


class EnrichmentTarget(BaseModel):
    """A validated lookup target.

    Tool arguments arrive from an LLM, which gets them from alert text. They
    are validated here before any source sees them - a tool argument never
    reaches an HTTP path unchecked.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: TargetType
    value: str

    @model_validator(mode="after")
    def _normalize(self) -> EnrichmentTarget:
        value = self.value.strip()
        if not value:
            raise InvalidTarget("empty indicator")

        if self.type is TargetType.IP:
            try:
                normalized = str(ipaddress.ip_address(value))
            except ValueError as exc:
                raise InvalidTarget(f"not an IP address: {value!r}") from exc
        elif self.type is TargetType.DOMAIN:
            normalized = value.lower().rstrip(".")
            if not DOMAIN_RE.match(normalized):
                raise InvalidTarget(f"not a domain: {value!r}")
        elif self.type is TargetType.TECHNIQUE:
            normalized = value.upper()
            if not TECHNIQUE_RE.match(normalized):
                raise InvalidTarget(f"not a MITRE ATT&CK technique id: {value!r}")
        else:
            normalized = value.lower()
            expected = {"md5": 32, "sha1": 40, "sha256": 64}[self.type.value]
            if len(normalized) != expected or not HEX_RE.match(normalized):
                raise InvalidTarget(f"not a {self.type.value} digest: {value!r}")

        object.__setattr__(self, "value", normalized)
        return self

    @classmethod
    def parse(cls, type_: str | TargetType, value: str) -> EnrichmentTarget:
        """Build a target, raising InvalidTarget for anything malformed.

        Pydantic wraps a validator's ValueError in a ValidationError, which
        callers would have to know about. Every construction path funnels
        through here so there is exactly one exception type to handle - the
        MCP tools depend on catching it to answer instead of raising.
        """
        try:
            target_type = TargetType(str(type_).strip().lower())
        except ValueError as exc:
            raise InvalidTarget(f"unknown indicator type: {type_!r}") from exc
        try:
            return cls(type=target_type, value=str(value))
        except InvalidTarget:
            raise
        except ValidationError as exc:
            raise InvalidTarget(_first_error(exc, value)) from exc

    @classmethod
    def from_hash(cls, digest: str) -> EnrichmentTarget:
        """Infer the hash type from the digest length."""
        candidate = str(digest).strip().lower()
        name = _HASH_LENGTHS.get(len(candidate))
        if name is None:
            raise InvalidTarget(f"not an md5/sha1/sha256 digest: {digest!r}")
        return cls.parse(name, candidate)

    def cache_key(self, source: str) -> str:
        return f"intel:v1:{source}:{self.type.value}:{self.value}"

    def __str__(self) -> str:  # pragma: no cover - debugging aid
        return f"{self.type.value}:{self.value}"


def content_digest(payload: Any) -> str:
    """Stable sha256 over a JSON-serializable payload."""
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def make_raw_ref(source: str, target: EnrichmentTarget, payload: Any) -> str:
    """Content-addressed citation handle for a raw intel response."""
    return f"{source}:{target.type.value}:{target.value}@sha256:{content_digest(payload)[:16]}"


def parse_raw_ref(raw_ref: str) -> dict[str, str] | None:
    """Take a citation handle apart: ``source:type:value@sha256:digest``.

    Returns ``None`` for anything that is not one. The console resolves
    citations by handing this back the string the model cited, so it has to
    treat the input as untrusted: a malformed handle is a miss, never an
    exception and never a lookup against a field it guessed at.
    """
    text = str(raw_ref).strip()
    head, marker, digest = text.partition("@sha256:")
    if not marker or not digest:
        return None
    parts = head.split(":", 2)
    if len(parts) != 3 or not all(parts):
        return None
    source, target_type, value = parts
    if target_type not in {t.value for t in TargetType}:
        return None
    return {
        "source": source,
        "target_type": target_type,
        "target": value,
        "digest": digest,
    }


def clean_labels(values: Any) -> list[str]:
    """Keep only labels that fit the controlled shape. Drop the rest."""
    if not values:
        return []
    items = values if isinstance(values, list | tuple | set) else [values]
    out: list[str] = []
    for item in items:
        text = str(item).strip().lower().replace(" ", "-")
        if not LABEL_RE.match(text) or text in out:
            continue
        if len([s for s in text.split("-") if s]) > MAX_LABEL_SEGMENTS:
            continue
        out.append(text)
        if len(out) >= MAX_LABELS:
            break
    return sorted(out)


def verdict_from_score(score: float) -> Verdict:
    if score >= 0.8:
        return Verdict.MALICIOUS
    if score >= 0.4:
        return Verdict.SUSPICIOUS
    return Verdict.BENIGN


class Enrichment(BaseModel):
    """One source's answer about one indicator. This is citable evidence."""

    model_config = ConfigDict(extra="forbid")

    indicator: str
    indicator_type: TargetType
    verdict: Verdict = Verdict.UNKNOWN
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    source: str
    fetched_at: datetime
    cached: bool = False
    raw_ref: str | None = None
    error: str | None = None
    failure_kind: FailureKind | None = None

    # Typed detail only. No vendor prose reaches this model.
    labels: list[str] = Field(default_factory=list)
    stats: dict[str, int] = Field(default_factory=dict)
    attack_techniques: list[str] = Field(default_factory=list)
    technique_name: str | None = None
    technique_tactics: list[str] = Field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None

    @field_validator("fetched_at", "first_seen", "last_seen")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    @field_validator("labels")
    @classmethod
    def _labels(cls, value: list[str]) -> list[str]:
        return clean_labels(value)

    @field_validator("stats", mode="before")
    @classmethod
    def _stats(cls, value: Any) -> dict[str, int]:
        if not isinstance(value, dict):
            return {}
        out: dict[str, int] = {}
        for key, raw in list(value.items())[:MAX_STATS]:
            name = str(key).strip().lower()
            if not LABEL_RE.match(name):
                continue
            try:
                out[name] = int(raw)
            except (TypeError, ValueError):
                continue
        return out

    @field_validator("attack_techniques")
    @classmethod
    def _techniques(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for item in value:
            text = str(item).strip().upper()
            if TECHNIQUE_RE.match(text) and text not in out:
                out.append(text)
        return out

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def citable(self) -> bool:
        """Can triage cite this as evidence? Only if it carries a raw ref."""
        return self.error is None and bool(self.raw_ref)

    def prompt_safe(self) -> dict[str, Any]:
        """The only projection of an enrichment that may reach a model."""
        out: dict[str, Any] = {
            "indicator": self.indicator,
            "indicator_type": self.indicator_type.value,
            "source": self.source,
            "verdict": self.verdict.value,
            "score": round(self.score, 3),
            "cached": self.cached,
            "raw_ref": self.raw_ref,
        }
        if self.labels:
            out["labels"] = self.labels
        if self.stats:
            out["stats"] = self.stats
        if self.attack_techniques:
            out["attack_techniques"] = self.attack_techniques
        if self.technique_name:
            out["technique_name"] = self.technique_name
        if self.technique_tactics:
            out["technique_tactics"] = self.technique_tactics
        if self.error:
            # The kind, never the vendor's error prose.
            out["error"] = (self.failure_kind or FailureKind.HTTP_ERROR).value
        return out

    @classmethod
    def failed(
        cls,
        source: str,
        target: EnrichmentTarget,
        kind: FailureKind,
        detail: str,
        *,
        fetched_at: datetime | None = None,
    ) -> Enrichment:
        """An unknown verdict carrying the reason. Never raises to the caller."""
        return cls(
            indicator=target.value,
            indicator_type=target.type,
            verdict=Verdict.UNKNOWN,
            score=0.0,
            source=source,
            fetched_at=fetched_at or datetime.now(tz=UTC),
            cached=False,
            raw_ref=None,
            error=detail,
            failure_kind=kind,
        )


class SourceFailure(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    kind: FailureKind
    detail: str

    def prompt_safe(self) -> dict[str, str]:
        return {"source": self.source, "kind": self.kind.value}


class EnrichmentBundle(BaseModel):
    """Every source's answer about one indicator, plus what went wrong.

    `complete` is the signal milestone 4 keys on: when a source failed, the
    picture is partial and triage must lower its confidence rather than
    treating "no data" as "nothing found".
    """

    model_config = ConfigDict(extra="forbid")

    indicator: str
    indicator_type: TargetType
    verdict: Verdict = Verdict.UNKNOWN
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    fetched_at: datetime
    records: list[Enrichment] = Field(default_factory=list)
    sources_ok: list[str] = Field(default_factory=list)
    sources_failed: list[SourceFailure] = Field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.sources_failed

    @property
    def confidence_penalty(self) -> float:
        """How much triage should discount its confidence, 0.0-0.5.

        One missing source out of three is a bigger deal than it looks: the
        missing one may be the one that would have said 'malicious'.
        """
        if not self.sources_failed:
            return 0.0
        attempted = len(self.sources_ok) + len(self.sources_failed)
        if attempted == 0:
            return 0.5
        return round(min(0.5, 0.5 * len(self.sources_failed) / attempted), 3)

    @property
    def citations(self) -> list[str]:
        return [r.raw_ref for r in self.records if r.citable and r.raw_ref]

    @classmethod
    def assemble(
        cls,
        target: EnrichmentTarget,
        records: list[Enrichment],
        *,
        fetched_at: datetime | None = None,
    ) -> EnrichmentBundle:
        """Worst verdict wins; the score is the highest any source reported.

        Deliberately not an average: one source saying 'malicious' with high
        confidence must not be diluted by two that have never seen the
        indicator.
        """
        ok = [r for r in records if r.ok]
        failed = [
            SourceFailure(
                source=r.source,
                kind=r.failure_kind or FailureKind.HTTP_ERROR,
                detail=r.error or "unknown error",
            )
            for r in records
            if not r.ok
        ]

        # A source with no record has no opinion. Letting its "unknown"
        # outrank another source's "benign" would make a clean indicator look
        # unresolved whenever any single source had never seen it.
        opinions = [r for r in ok if r.verdict is not Verdict.UNKNOWN]
        verdict = Verdict.UNKNOWN
        score = 0.0
        if opinions:
            verdict = max((r.verdict for r in opinions), key=lambda v: v.rank)
            score = max(r.score for r in opinions)

        return cls(
            indicator=target.value,
            indicator_type=target.type,
            verdict=verdict,
            score=score,
            fetched_at=fetched_at or datetime.now(tz=UTC),
            records=records,
            sources_ok=[r.source for r in ok],
            sources_failed=failed,
        )

    def prompt_safe(self) -> dict[str, Any]:
        return {
            "indicator": self.indicator,
            "indicator_type": self.indicator_type.value,
            "verdict": self.verdict.value,
            "score": round(self.score, 3),
            "complete": self.complete,
            "confidence_penalty": self.confidence_penalty,
            "sources_ok": self.sources_ok,
            "sources_failed": [f.prompt_safe() for f in self.sources_failed],
            "records": [r.prompt_safe() for r in self.records],
            "citations": self.citations,
        }
