"""The hash chain: canonical form, hashing, and verification.

An audit entry's hash covers its sequence number, timestamp, event kind,
actor, the hash of its payload, and the hash of the entry before it. Changing
any of those changes the hash, and because each entry commits to its
predecessor, changing an old entry invalidates every entry after it.

Three things this file is careful about, because each is a way a hash chain
quietly stops meaning anything:

**Canonical form.** Two serialisations of the same content must hash the same,
or verification fails on a round trip through Postgres. Keys are sorted,
separators are fixed, non-ASCII is preserved rather than escaped, and
timestamps are normalised to UTC with a fixed format. A float that arrives as
``1.0`` and leaves as ``1`` would break the chain, so numbers are formatted
explicitly.

**The payload is hashed, not just stored.** The entry's own hash covers
``payload_hash``, so the payload cannot be edited without detection even
though it lives in a separate column.

**A deleted tail is invisible from the inside.** Walking the chain cannot
detect that the last N entries were removed: what remains is still internally
consistent. That is what the checkpoint is for - a head hash recorded
elsewhere, compared against the current head.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

#: The first entry's prev_hash. 64 zeros: a value no SHA-256 digest can take
#: by accident, so "is this the genesis entry?" is a cheap, unambiguous check.
GENESIS_PREV_HASH = "0" * 64

#: Timestamps go into the canonical form at microsecond resolution in UTC.
#: Postgres TIMESTAMPTZ keeps microseconds, so this survives a round trip;
#: nanoseconds would not.
TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%f%z"

HASH_HEX_LENGTH = 64


class ChainError(ValueError):
    """The chain is not what it claims to be."""


def _normalise(value: Any) -> Any:
    """Everything that goes into a hash, in a form that round-trips.

    Rejects what it cannot represent faithfully rather than coercing it: a
    silent coercion here shows up months later as an audit log that will not
    verify, with no way to tell what it used to say.
    """
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float):
        # repr() round-trips a float exactly in Python, and json.dumps uses
        # it, so 1.0 stays "1.0" rather than collapsing to "1".
        if value != value or value in (float("inf"), float("-inf")):
            raise ChainError(f"cannot hash non-finite number: {value!r}")
        return value
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=UTC)
        return moment.astimezone(UTC).strftime(TS_FORMAT)
    if isinstance(value, Mapping):
        return {str(k): _normalise(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list | tuple):
        # Order is preserved: a plan's actions are a sequence, and reordering
        # them changes what would be executed.
        return [_normalise(v) for v in value]
    if isinstance(value, set | frozenset):
        return [_normalise(v) for v in sorted(value, key=str)]
    raise ChainError(f"cannot hash a {type(value).__name__}")


def canonical_json(payload: Any) -> str:
    """The one serialisation used for every hash in this system."""
    return json.dumps(
        _normalise(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hash_payload(payload: Any) -> str:
    """SHA-256 over a payload's canonical form."""
    return sha256_hex(canonical_json(payload))


def entry_hash(
    *,
    seq: int,
    ts: datetime,
    kind: str,
    actor: str,
    payload_hash: str,
    prev_hash: str,
    incident_id: str | None = None,
    plan_hash: str | None = None,
) -> str:
    """The hash an entry commits to.

    ``incident_id`` and ``plan_hash`` are inside the hash, not merely indexed
    alongside it. They are how an investigator finds the entries for one
    incident, so moving an entry to a different incident has to be as
    detectable as changing its payload.
    """
    if len(prev_hash) != HASH_HEX_LENGTH:
        raise ChainError(f"prev_hash is not a sha256 digest: {prev_hash!r}")
    if len(payload_hash) != HASH_HEX_LENGTH:
        raise ChainError(f"payload_hash is not a sha256 digest: {payload_hash!r}")
    if seq < 0:
        raise ChainError(f"sequence numbers start at 0: {seq}")

    return sha256_hex(
        canonical_json(
            {
                "seq": seq,
                "ts": ts,
                "kind": kind,
                "actor": actor,
                "incident_id": incident_id,
                "plan_hash": plan_hash,
                "payload_hash": payload_hash,
                "prev_hash": prev_hash,
            }
        )
    )


# --------------------------------------------------------------------------
# Verification
# --------------------------------------------------------------------------


class Verification:
    """What a walk of the chain found.

    Deliberately reports the *first* break rather than a count. A chain breaks
    at one point and everything after it is downstream of that break, so a
    tally of 400 bad entries describes one edit and tells an investigator
    nothing about where to look.
    """

    __slots__ = (
        "checked",
        "detail",
        "expected_head",
        "first_bad_hash",
        "first_bad_seq",
        "head_hash",
        "reason",
    )

    def __init__(
        self,
        *,
        checked: int = 0,
        first_bad_seq: int | None = None,
        first_bad_hash: str | None = None,
        reason: str = "",
        detail: str = "",
        head_hash: str | None = None,
        expected_head: str | None = None,
    ) -> None:
        self.checked = checked
        self.first_bad_seq = first_bad_seq
        self.first_bad_hash = first_bad_hash
        self.reason = reason
        self.detail = detail
        self.head_hash = head_hash
        self.expected_head = expected_head

    @property
    def ok(self) -> bool:
        return self.first_bad_seq is None and self.reason == ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "entries_checked": self.checked,
            "head_hash": self.head_hash,
            "first_bad_seq": self.first_bad_seq,
            "first_bad_hash": self.first_bad_hash,
            "reason": self.reason,
            "detail": self.detail,
            "expected_head": self.expected_head,
        }

    def __repr__(self) -> str:  # pragma: no cover - diagnostics
        if self.ok:
            return f"<Verification ok checked={self.checked} head={self.head_hash}>"
        return f"<Verification BROKEN at seq={self.first_bad_seq}: {self.reason}>"


def verify_chain(
    entries: Sequence[Mapping[str, Any]],
    *,
    checkpoint: Mapping[str, Any] | None = None,
) -> Verification:
    """Walk the chain in order and report the first entry that does not hold.

    Each entry is checked four ways: its sequence number follows the last, its
    ``prev_hash`` equals the previous entry's ``hash``, its payload still
    hashes to ``payload_hash``, and its own hash is the hash of its contents.
    The second and fourth together are what make an edit anywhere invalidate
    everything after it.

    ``checkpoint`` is how tail deletion is caught. A chain missing its last
    entries is internally perfect, so the only way to notice is to compare the
    head against a value recorded when the head was somewhere further on.
    """
    if not entries:
        if checkpoint:
            return Verification(
                reason="empty_chain",
                detail=(
                    "the log is empty but a checkpoint exists at seq "
                    f"{checkpoint.get('seq')}: every entry has been removed"
                ),
                expected_head=str(checkpoint.get("head_hash") or "") or None,
            )
        return Verification(checked=0, head_hash=None)

    previous_hash = GENESIS_PREV_HASH
    previous_seq = -1
    head_hash: str | None = None

    # What the checkpoint claims, read before the walk so the entry AT that
    # sequence number can be compared as we pass it. Comparing only the final
    # head is not enough: a chain rebuilt from the middle and then extended
    # has a head the checkpoint never saw and nothing to compare it with.
    checkpoint_seq = int(checkpoint.get("seq", -1)) if checkpoint else -1
    hash_at_checkpoint: str | None = None

    for entry in entries:
        seq = int(entry["seq"])
        stored_hash = str(entry["hash"])
        stored_prev = str(entry["prev_hash"])
        stored_payload_hash = str(entry["payload_hash"])

        if seq != previous_seq + 1:
            return Verification(
                checked=max(0, previous_seq + 1),
                first_bad_seq=seq,
                first_bad_hash=stored_hash,
                reason="sequence_gap",
                detail=f"expected seq {previous_seq + 1}, found {seq}",
                head_hash=head_hash,
            )

        if stored_prev != previous_hash:
            return Verification(
                checked=seq,
                first_bad_seq=seq,
                first_bad_hash=stored_hash,
                reason="broken_link",
                detail=(
                    f"entry {seq} claims parent {stored_prev[:16]}..., "
                    f"but entry {seq - 1} hashes to {previous_hash[:16]}..."
                ),
                head_hash=head_hash,
            )

        if "payload" in entry:
            recomputed_payload = hash_payload(entry["payload"])
            if recomputed_payload != stored_payload_hash:
                return Verification(
                    checked=seq,
                    first_bad_seq=seq,
                    first_bad_hash=stored_hash,
                    reason="payload_tampered",
                    detail=(
                        f"entry {seq} payload hashes to {recomputed_payload[:16]}..., "
                        f"recorded as {stored_payload_hash[:16]}..."
                    ),
                    head_hash=head_hash,
                )

        recomputed = entry_hash(
            seq=seq,
            ts=entry["ts"],
            kind=str(entry["kind"]),
            actor=str(entry["actor"]),
            payload_hash=stored_payload_hash,
            prev_hash=stored_prev,
            incident_id=entry.get("incident_id"),
            plan_hash=entry.get("plan_hash"),
        )
        if recomputed != stored_hash:
            return Verification(
                checked=seq,
                first_bad_seq=seq,
                first_bad_hash=stored_hash,
                reason="hash_mismatch",
                detail=(
                    f"entry {seq} recomputes to {recomputed[:16]}..., "
                    f"stored as {stored_hash[:16]}..."
                ),
                head_hash=head_hash,
            )

        previous_hash = stored_hash
        previous_seq = seq
        head_hash = stored_hash
        if seq == checkpoint_seq:
            hash_at_checkpoint = stored_hash

    checked = previous_seq + 1

    if checkpoint:
        expected_head = str(checkpoint.get("head_hash") or "")
        expected_seq = int(checkpoint.get("seq", -1))
        if expected_seq > previous_seq:
            return Verification(
                checked=checked,
                first_bad_seq=previous_seq + 1,
                reason="tail_truncated",
                detail=(
                    f"checkpoint recorded head at seq {expected_seq}, "
                    f"the log now ends at seq {previous_seq}: "
                    f"{expected_seq - previous_seq} entries removed from the tail"
                ),
                head_hash=head_hash,
                expected_head=expected_head or None,
            )
        if (
            expected_seq < previous_seq
            and expected_head
            and hash_at_checkpoint is not None
            and hash_at_checkpoint != expected_head
        ):
            # The chain has grown past the checkpoint, which is normal - but
            # the entry the checkpoint named must still be the one that is
            # there. This is the case where someone rewrote history and kept
            # appending, so the head looks like nothing in particular.
            return Verification(
                checked=checked,
                first_bad_seq=expected_seq,
                first_bad_hash=hash_at_checkpoint,
                reason="head_mismatch",
                detail=(
                    f"checkpoint records {expected_head[:16]}... at seq "
                    f"{expected_seq}, the log holds {hash_at_checkpoint[:16]}... "
                    "there: the chain was rewritten at or before that entry and "
                    "then extended"
                ),
                head_hash=head_hash,
                expected_head=expected_head,
            )
        if expected_seq == previous_seq and expected_head and expected_head != head_hash:
            return Verification(
                checked=checked,
                first_bad_seq=previous_seq,
                first_bad_hash=head_hash,
                reason="head_mismatch",
                detail=(
                    f"checkpoint records head {expected_head[:16]}... at seq "
                    f"{expected_seq}, the log holds {str(head_hash)[:16]}..."
                ),
                head_hash=head_hash,
                expected_head=expected_head,
            )

    return Verification(checked=checked, head_hash=head_hash)
