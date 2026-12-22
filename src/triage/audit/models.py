"""What an audit entry is, and what may go in one.

The payload rule is the one worth stating twice: **no secrets and no raw
untrusted text**. An audit log is the thing an investigator reads months
later, it gets exported, and it is the last place anyone looks for a leaked
credential. So payloads carry identifiers, hashes, enum values and numbers.
Where free text is genuinely needed - an analyst's note on an approval, a
model's rationale - it is text written by a person or by the model *about* the
incident, never text copied out of an alert or a vendor response.

``build_payload`` enforces that structurally: it walks the payload and rejects
anything that looks like a credential, and it caps string length so a
smuggled blob cannot ride along.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from triage.audit.chain import GENESIS_PREV_HASH, HASH_HEX_LENGTH, hash_payload

#: A payload is a record, not a document. Anything longer is a sign that raw
#: text is being smuggled through a field that was meant to hold an id.
MAX_PAYLOAD_STRING = 512
MAX_PAYLOAD_KEYS = 40

#: Keys whose values never belong in an audit payload, whatever they hold.
#: Matched on the key, because the value is exactly what must not be read.
SECRET_KEY_RE = re.compile(
    r"(^|_)(password|passwd|secret|token|api_?key|credential|authorization|cookie|"
    r"private_?key|bearer|session_?key)(_|$)",
    re.IGNORECASE,
)


class AuditError(ValueError):
    """A payload that must not be written."""


class EventKind(StrEnum):
    """Every event the system records.

    One flat enum rather than a hierarchy: the audit log is read by filtering
    and grepping, and a nested kind would mean two fields to get right.
    """

    GENESIS = "genesis"

    #: Milestone 4, wired into the chain in milestone 6.
    TRIAGE_COMPLETED = "triage_completed"

    #: Milestone 5.
    PLAN_PROPOSED = "plan_proposed"
    PLAN_REJECTED_INVALID = "plan_rejected_invalid"
    DRY_RUN = "dry_run"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_DENIED = "approval_denied"
    APPROVAL_REJECTED = "approval_rejected"
    APPROVAL_EXPIRED = "approval_expired"
    EXECUTION_REFUSED = "execution_refused"
    EXECUTION_STARTED = "execution_started"
    EXECUTION_COMPLETED = "execution_completed"
    EXECUTION_FAILED = "execution_failed"

    #: Operational.
    CHECKPOINT_EXPORTED = "checkpoint_exported"
    VERIFY_FAILED = "verify_failed"


#: Kinds that record a refusal or a failure. Useful to an investigator asking
#: "what did this system decline to do?", which is a different question from
#: "what did it do?" and usually the more interesting one.
REFUSAL_KINDS: frozenset[EventKind] = frozenset(
    {
        EventKind.PLAN_REJECTED_INVALID,
        EventKind.APPROVAL_DENIED,
        EventKind.APPROVAL_REJECTED,
        EventKind.APPROVAL_EXPIRED,
        EventKind.EXECUTION_REFUSED,
        EventKind.EXECUTION_FAILED,
        EventKind.VERIFY_FAILED,
    }
)


def _check_value(key: str, value: Any, depth: int = 0) -> Any:
    if depth > 6:
        raise AuditError(f"payload nests too deeply at {key!r}")
    if SECRET_KEY_RE.search(key):
        raise AuditError(
            f"{key!r} may not appear in an audit payload: "
            "record a hash or an identifier, never the credential"
        )
    if isinstance(value, str):
        if len(value) > MAX_PAYLOAD_STRING:
            raise AuditError(
                f"{key!r} is {len(value)} characters; audit payloads hold records, "
                f"not documents (limit {MAX_PAYLOAD_STRING}). Store a hash instead."
            )
        return value
    if isinstance(value, Mapping):
        return {str(k): _check_value(str(k), v, depth + 1) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_check_value(f"{key}[]", v, depth + 1) for v in value]
    return value


def build_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate a payload before it is hashed into the chain.

    Raises rather than redacting. A payload that had to be scrubbed on the way
    in is a caller passing the wrong thing, and silently rewriting it would
    leave the caller believing it recorded something it did not.
    """
    if len(payload) > MAX_PAYLOAD_KEYS:
        raise AuditError(f"payload has {len(payload)} keys, limit {MAX_PAYLOAD_KEYS}")
    return {str(k): _check_value(str(k), v) for k, v in payload.items()}


class AuditEntry(BaseModel):
    """One link in the chain."""

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(ge=0)
    ts: datetime
    kind: EventKind
    #: Who caused this. A service identity (``agent:triage``), an analyst
    #: (``analyst:sam@gamma.local``) or ``system`` for the genesis entry.
    actor: str = Field(min_length=1, max_length=200)
    incident_id: str | None = None
    plan_hash: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    payload_hash: str = Field(min_length=HASH_HEX_LENGTH, max_length=HASH_HEX_LENGTH)
    prev_hash: str = Field(min_length=HASH_HEX_LENGTH, max_length=HASH_HEX_LENGTH)
    hash: str = Field(min_length=HASH_HEX_LENGTH, max_length=HASH_HEX_LENGTH)

    @field_validator("ts")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    @property
    def is_genesis(self) -> bool:
        return self.prev_hash == GENESIS_PREV_HASH

    @property
    def is_refusal(self) -> bool:
        return self.kind in REFUSAL_KINDS

    def for_verification(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "kind": self.kind.value,
            "actor": self.actor,
            "incident_id": self.incident_id,
            "plan_hash": self.plan_hash,
            "payload": self.payload,
            "payload_hash": self.payload_hash,
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }

    def summary_line(self) -> str:
        where = f"  {self.incident_id}" if self.incident_id else ""
        return (
            f"{self.seq:>6}  {self.ts:%Y-%m-%d %H:%M:%S}  {self.kind.value:<24} "
            f"{self.actor:<28} {self.hash[:12]}{where}"
        )


class Checkpoint(BaseModel):
    """A head hash recorded outside the chain.

    The chain cannot detect its own tail being cut off: what remains verifies
    perfectly. A checkpoint is the external witness - exported to a file, a
    second store, or an object-lock bucket - that says "at this time the head
    was here".
    """

    model_config = ConfigDict(extra="forbid")

    seq: int = Field(ge=0)
    head_hash: str = Field(min_length=HASH_HEX_LENGTH, max_length=HASH_HEX_LENGTH)
    entry_count: int = Field(ge=0)
    exported_at: datetime
    note: str = ""

    @field_validator("exported_at")
    @classmethod
    def _utc(cls, value: datetime) -> datetime:
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    def as_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "head_hash": self.head_hash,
            "entry_count": self.entry_count,
            "exported_at": self.exported_at.isoformat(),
            "note": self.note,
        }

    @property
    def fingerprint(self) -> str:
        """A short hash of the checkpoint itself, for quoting in a ticket."""
        return hash_payload(self.as_dict())[:16]
