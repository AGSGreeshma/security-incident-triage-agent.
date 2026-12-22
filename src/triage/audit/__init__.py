"""The append-only, hash-chained audit log.

Every consequential event lands here: a triage verdict, a plan proposed, a dry
run, an approval granted or refused, an execution and its outcome. Entries are
chained - each commits to the hash of the one before - so editing an old entry
invalidates every entry after it.

What the chain cannot do on its own is notice that its tail was cut off: what
remains verifies perfectly. That is what a ``Checkpoint`` is for, and why
``python -m triage.audit checkpoint`` exports the head hash somewhere the
database cannot reach.
"""

from triage.audit.chain import (
    GENESIS_PREV_HASH,
    ChainError,
    Verification,
    canonical_json,
    entry_hash,
    hash_payload,
    sha256_hex,
    verify_chain,
)
from triage.audit.models import (
    REFUSAL_KINDS,
    AuditEntry,
    AuditError,
    Checkpoint,
    EventKind,
    build_payload,
)
from triage.audit.repository import (
    GENESIS_ACTOR,
    AuditLog,
    InMemoryAuditLog,
    PostgresAuditLog,
    audit_log_for,
)

__all__ = [
    "GENESIS_ACTOR",
    "GENESIS_PREV_HASH",
    "REFUSAL_KINDS",
    "AuditEntry",
    "AuditError",
    "AuditLog",
    "ChainError",
    "Checkpoint",
    "EventKind",
    "InMemoryAuditLog",
    "PostgresAuditLog",
    "Verification",
    "audit_log_for",
    "build_payload",
    "canonical_json",
    "entry_hash",
    "hash_payload",
    "sha256_hex",
    "verify_chain",
]
