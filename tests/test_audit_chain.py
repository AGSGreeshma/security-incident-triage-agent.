"""The hash chain, and what it can and cannot detect on its own.

The division of labour is the thing to keep straight:

* The chain detects any change to an entry that remains in the log - an edited
  payload, a rewritten actor, a resequenced row, a forged link.
* The chain **cannot** detect its own tail being cut. What remains verifies
  perfectly, because a prefix of a valid chain is a valid chain.
* A checkpoint held outside the log is what closes that gap, and the tests for
  truncation all pass one.

A test suite that only covered the first bullet would leave the impression
that the chain is sufficient by itself, which is the mistake the checkpoint
exists to prevent.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from triage.audit.chain import (
    GENESIS_PREV_HASH,
    ChainError,
    canonical_json,
    entry_hash,
    hash_payload,
    sha256_hex,
    verify_chain,
)
from triage.audit.models import (
    AuditEntry,
    AuditError,
    Checkpoint,
    EventKind,
    build_payload,
)
from triage.audit.repository import InMemoryAuditLog

BASE = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)


def entry(
    seq: int,
    prev_hash: str,
    *,
    kind: EventKind = EventKind.DRY_RUN,
    actor: str = "service:executor",
    payload: dict | None = None,
    incident_id: str | None = "INC-1",
) -> AuditEntry:
    body = payload if payload is not None else {"n": seq}
    ts = BASE + timedelta(seconds=seq)
    digest = hash_payload(body)
    return AuditEntry(
        seq=seq,
        ts=ts,
        kind=kind,
        actor=actor,
        payload=body,
        payload_hash=digest,
        prev_hash=prev_hash,
        hash=entry_hash(
            seq=seq,
            ts=ts,
            kind=kind,
            actor=actor,
            payload_hash=digest,
            prev_hash=prev_hash,
            incident_id=incident_id,
            plan_hash=None,
        ),
        incident_id=incident_id,
    )


def verify(
    entries: list[AuditEntry], checkpoint: Checkpoint | None = None
):  # noqa: ANN201
    """``verify_chain`` over models.

    It takes mappings, as the repository hands it rows; this converts the same
    way the repository does, so the tests exercise the real call shape.
    """
    return verify_chain(
        [e.for_verification() for e in entries],
        checkpoint=checkpoint.as_dict() if checkpoint else None,
    )


def chain(length: int) -> list[AuditEntry]:
    entries = [entry(0, GENESIS_PREV_HASH, kind=EventKind.GENESIS, actor="system")]
    for seq in range(1, length):
        entries.append(entry(seq, entries[-1].hash))
    return entries


class TestCanonicalJson:
    def test_key_order_does_not_change_the_hash(self) -> None:
        assert hash_payload({"a": 1, "b": 2}) == hash_payload({"b": 2, "a": 1})

    def test_nested_key_order_does_not_either(self) -> None:
        left = {"outer": {"a": 1, "b": {"c": 3, "d": 4}}}
        right = {"outer": {"b": {"d": 4, "c": 3}, "a": 1}}
        assert hash_payload(left) == hash_payload(right)

    def test_list_order_does_change_it(self) -> None:
        """Order is meaning in a list, unlike in an object."""
        assert hash_payload({"a": [1, 2]}) != hash_payload({"a": [2, 1]})

    def test_whitespace_is_not_in_the_encoding(self) -> None:
        assert " " not in canonical_json({"a": 1, "b": 2}).replace('"a"', "").replace('"b"', "")

    def test_datetimes_are_encoded_stably(self) -> None:
        moment = datetime(2026, 3, 14, 9, 0, 0, tzinfo=UTC)
        assert hash_payload({"at": moment}) == hash_payload({"at": moment})

    def test_a_non_finite_float_is_refused(self) -> None:
        """NaN does not round-trip through JSON, so it cannot be hashed stably."""
        with pytest.raises(ChainError):
            hash_payload({"score": float("nan")})

    def test_infinity_is_refused(self) -> None:
        with pytest.raises(ChainError):
            hash_payload({"score": float("inf")})

    def test_an_unknown_type_is_refused(self) -> None:
        with pytest.raises(ChainError):
            hash_payload({"obj": object()})

    def test_sha256_hex_is_64_characters(self) -> None:
        assert len(sha256_hex("anything")) == 64


class TestAnIntactChain:
    def test_a_single_genesis_entry_verifies(self) -> None:
        result = verify(chain(1))
        assert result.ok
        assert result.checked == 1

    def test_a_long_chain_verifies(self) -> None:
        result = verify(chain(50))
        assert result.ok
        assert result.checked == 50

    def test_an_empty_chain_with_no_checkpoint_is_fine(self) -> None:
        """A system that has not written anything yet is not a tampered one."""
        result = verify([])
        assert result.ok
        assert result.checked == 0

    def test_an_empty_chain_against_a_checkpoint_is_caught(self) -> None:
        """Here it is tampering: a checkpoint says there was something."""
        checkpoint = Checkpoint(
            seq=4, head_hash="a" * 64, entry_count=5, exported_at=BASE
        )
        result = verify([], checkpoint)
        assert not result.ok
        assert result.reason == "empty_chain"

    def test_the_head_hash_is_reported(self) -> None:
        entries = chain(5)
        result = verify(entries)
        assert result.head_hash == entries[-1].hash


class TestTamperDetection:
    def test_an_edited_payload_is_caught(self) -> None:
        """The payload hash is covered by the entry hash, so editing shows."""
        entries = chain(5)
        entries[2] = entries[2].model_copy(update={"payload": {"n": 999}})

        result = verify(entries)

        assert not result.ok
        assert result.reason == "payload_tampered"
        assert result.first_bad_seq == 2

    def test_an_edited_payload_with_its_hash_updated_is_still_caught(self) -> None:
        """Updating payload_hash too does not help: the entry hash covers it."""
        entries = chain(5)
        body = {"n": 999}
        entries[2] = entries[2].model_copy(
            update={"payload": body, "payload_hash": hash_payload(body)}
        )

        result = verify(entries)

        assert not result.ok
        assert result.reason == "hash_mismatch"
        assert result.first_bad_seq == 2

    def test_a_rewritten_actor_is_caught(self) -> None:
        entries = chain(5)
        entries[3] = entries[3].model_copy(update={"actor": "analyst:someone@else"})

        result = verify(entries)

        assert not result.ok
        assert result.first_bad_seq == 3

    def test_a_rewritten_timestamp_is_caught(self) -> None:
        entries = chain(5)
        entries[1] = entries[1].model_copy(update={"ts": BASE + timedelta(days=1)})

        result = verify(entries)

        assert not result.ok

    def test_a_deleted_middle_entry_is_caught(self) -> None:
        entries = chain(6)
        del entries[3]

        result = verify(entries)

        assert not result.ok
        assert result.reason in {"sequence_gap", "broken_link"}

    def test_reordered_entries_are_caught(self) -> None:
        entries = chain(6)
        entries[2], entries[4] = entries[4], entries[2]

        result = verify(entries)

        assert not result.ok

    def test_a_forged_link_is_caught(self) -> None:
        """Rewriting prev_hash to re-point the chain past a removed entry."""
        entries = chain(6)
        entries[3] = entries[3].model_copy(update={"prev_hash": entries[1].hash})

        result = verify(entries)

        assert not result.ok
        assert result.reason in {"broken_link", "hash_mismatch"}

    def test_a_wholesale_re_chain_from_the_middle_is_caught_by_the_checkpoint(self) -> None:
        """The hardest case: an attacker who rebuilds the chain correctly.

        Entries from seq 3 on are re-hashed into a consistent chain carrying
        different content. The chain itself cannot object - it is valid - and
        only the checkpoint's recorded head says it is not the chain that was
        written.
        """
        original = chain(6)
        checkpoint = Checkpoint(
            seq=original[-1].seq,
            head_hash=original[-1].hash,
            entry_count=len(original),
            exported_at=BASE,
        )

        rebuilt = original[:3]
        for seq in range(3, 6):
            rebuilt.append(
                entry(seq, rebuilt[-1].hash, payload={"n": seq, "tampered": True})
            )

        assert verify(rebuilt).ok, "the rebuilt chain is internally consistent"

        result = verify(rebuilt, checkpoint)

        assert not result.ok
        assert result.reason == "head_mismatch"

    def test_the_genesis_entry_must_have_the_genesis_prev_hash(self) -> None:
        entries = chain(3)
        entries[0] = entries[0].model_copy(update={"prev_hash": "f" * 64})

        result = verify(entries)

        assert not result.ok


class TestTruncation:
    def test_a_cut_tail_verifies_without_a_checkpoint(self) -> None:
        """The gap the checkpoint exists to close.

        This test asserts the *weakness*, deliberately. A prefix of a valid
        chain is a valid chain, so the log cannot witness its own truncation;
        recording that here keeps anyone from concluding the chain alone is
        enough.
        """
        entries = chain(6)
        truncated = entries[:4]

        assert verify(truncated).ok

    def test_a_cut_tail_is_caught_with_a_checkpoint(self) -> None:
        entries = chain(6)
        checkpoint = Checkpoint(
            seq=entries[-1].seq,
            head_hash=entries[-1].hash,
            entry_count=len(entries),
            exported_at=BASE,
        )

        result = verify(entries[:4], checkpoint)

        assert not result.ok
        assert result.reason == "tail_truncated"
        assert result.expected_head == checkpoint.head_hash

    def test_the_detail_says_how_many_went_missing(self) -> None:
        entries = chain(10)
        checkpoint = Checkpoint(
            seq=entries[-1].seq,
            head_hash=entries[-1].hash,
            entry_count=len(entries),
            exported_at=BASE,
        )

        result = verify(entries[:7], checkpoint)

        assert "3 entries removed" in result.detail

    def test_a_chain_longer_than_its_checkpoint_is_fine(self) -> None:
        """Appending after a checkpoint is normal, not tampering."""
        entries = chain(10)
        checkpoint = Checkpoint(
            seq=entries[4].seq,
            head_hash=entries[4].hash,
            entry_count=5,
            exported_at=BASE,
        )

        result = verify(entries, checkpoint)

        assert result.ok

    def test_a_chain_that_diverged_after_the_checkpoint_is_caught(self) -> None:
        entries = chain(10)
        checkpoint = Checkpoint(
            seq=entries[4].seq,
            head_hash="c" * 64,  # a head this chain never had
            entry_count=5,
            exported_at=BASE,
        )

        result = verify(entries, checkpoint)

        assert not result.ok


class TestPayloadHygiene:
    """No secrets and no raw untrusted text in an audit payload."""

    @pytest.mark.parametrize(
        "key",
        [
            "api_key",
            "apikey",
            "secret",
            "password",
            "token",
            "capability_secret",
            "authorization",
            "VIRUSTOTAL_API_KEY",
        ],
    )
    def test_a_secret_looking_key_is_refused(self, key: str) -> None:
        """Raises rather than redacting.

        Redaction would let the call succeed and quietly drop a field the
        caller believed was recorded. Refusing makes the mistake visible where
        it is made.
        """
        with pytest.raises(AuditError, match=r"(?i)may not appear in an audit payload"):
            build_payload({key: "value", "ok": 1})

    def test_an_ordinary_payload_passes(self) -> None:
        payload = build_payload({"plan_id": "PLAN-1", "actions": 2})
        assert payload["plan_id"] == "PLAN-1"

    def test_an_over_long_string_is_refused(self) -> None:
        """Refused, not silently shortened.

        A truncated payload hashes perfectly well and tells whoever reads it
        something slightly untrue, which is worse than a loud failure at the
        point the oversized value was passed.
        """
        with pytest.raises(AuditError, match=r"(?i)limit|hash instead"):
            build_payload({"reason": "x" * 5000})

    def test_too_many_keys_is_refused(self) -> None:
        with pytest.raises(AuditError):
            build_payload({f"k{i}": i for i in range(200)})


class TestTheInMemoryLog:
    async def test_the_first_append_writes_genesis(self) -> None:
        log = InMemoryAuditLog()
        await log.append(EventKind.DRY_RUN, "service:executor", {"n": 1})

        entries = await log.entries(limit=10)
        assert entries[0].kind is EventKind.GENESIS
        assert entries[0].prev_hash == GENESIS_PREV_HASH
        assert entries[0].seq == 0

    async def test_appends_chain(self) -> None:
        log = InMemoryAuditLog()
        for i in range(5):
            await log.append(EventKind.DRY_RUN, "service:executor", {"n": i})

        entries = await log.entries(limit=20)
        for previous, current in zip(entries, entries[1:], strict=False):
            assert current.prev_hash == previous.hash
        assert (await log.verify()).ok

    async def test_concurrent_appends_keep_one_chain(self) -> None:
        """The property a hash chain loses first under concurrency.

        Two writers that each read the head and then append can both claim the
        same parent, forking the chain. The lock, and the UNIQUE (prev_hash)
        in migration 0003, are what prevent it.
        """
        import asyncio

        log = InMemoryAuditLog()
        await asyncio.gather(
            *(
                log.append(EventKind.DRY_RUN, "service:executor", {"n": i})
                for i in range(40)
            )
        )

        entries = await log.entries(limit=100)
        assert len(entries) == 41  # genesis + 40
        assert [e.seq for e in entries] == list(range(41))
        assert len({e.prev_hash for e in entries}) == 41, "no two entries share a parent"
        assert (await log.verify()).ok

    async def test_filtering_by_incident(self) -> None:
        log = InMemoryAuditLog()
        await log.append(EventKind.DRY_RUN, "a", {"n": 1}, incident_id="INC-1")
        await log.append(EventKind.DRY_RUN, "a", {"n": 2}, incident_id="INC-2")

        only = await log.entries(limit=10, incident_id="INC-1")

        assert [e.incident_id for e in only] == ["INC-1"]

    async def test_a_checkpoint_records_the_head(self) -> None:
        log = InMemoryAuditLog()
        for i in range(3):
            await log.append(EventKind.DRY_RUN, "a", {"n": i})
        head = await log.head()

        checkpoint = await log.save_checkpoint("test")

        assert head is not None
        assert checkpoint.head_hash == head.hash
        assert checkpoint.seq == head.seq

    async def test_a_checkpoint_of_an_empty_chain_is_refused(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            await InMemoryAuditLog().save_checkpoint()

    async def test_tampering_is_caught_against_a_checkpoint(self) -> None:
        log = InMemoryAuditLog()
        for i in range(5):
            await log.append(EventKind.DRY_RUN, "a", {"n": i})
        checkpoint = await log.save_checkpoint()

        log._tamper_payload(2, {"n": "edited"})

        result = await log.verify(checkpoint=checkpoint)
        assert not result.ok
        assert result.first_bad_seq == 2

    async def test_a_deleted_row_is_caught(self) -> None:
        log = InMemoryAuditLog()
        for i in range(5):
            await log.append(EventKind.DRY_RUN, "a", {"n": i})

        log._tamper_delete(2)

        assert not (await log.verify()).ok

    async def test_a_truncated_tail_is_caught_against_a_checkpoint(self) -> None:
        log = InMemoryAuditLog()
        for i in range(5):
            await log.append(EventKind.DRY_RUN, "a", {"n": i})
        checkpoint = await log.save_checkpoint()

        log._tamper_truncate(2)

        result = await log.verify(checkpoint=checkpoint)
        assert not result.ok
        assert result.reason == "tail_truncated"

    async def test_swapped_rows_are_caught(self) -> None:
        log = InMemoryAuditLog()
        for i in range(5):
            await log.append(EventKind.DRY_RUN, "a", {"n": i})

        log._tamper_swap(2, 3)

        assert not (await log.verify()).ok

    async def test_there_is_no_update_or_delete_method(self) -> None:
        """The API shape is part of the control.

        A repository with an ``update`` method is one a future caller will
        use. The tamper hooks exist, but are named so nobody reaches for them
        by accident.
        """
        log = InMemoryAuditLog()
        assert not hasattr(log, "update")
        assert not hasattr(log, "delete")
        assert not hasattr(log, "edit")
