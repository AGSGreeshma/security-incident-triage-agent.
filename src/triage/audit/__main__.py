"""Audit log CLI: migrate, verify, checkpoint, tail, show.

    python -m triage.audit migrate
    python -m triage.audit verify [--checkpoint FILE] [--json]
    python -m triage.audit checkpoint [--out FILE] [--note TEXT]
    python -m triage.audit tail [--limit N] [--incident INC-...]
    python -m triage.audit show SEQ

``checkpoint`` is the lighter control standing in for an object-lock mirror.
Writing the head hash to a file outside the database is what lets ``verify``
notice a truncated tail: the chain that remains after a tail is cut verifies
perfectly against itself, and only an external witness says how long it should
have been. The file is meant to be copied somewhere the database role cannot
reach - another host, a bucket, a printout - which is a property of where you
put it, not of this command.

``verify --checkpoint`` is the combination that matters, and is what the
``/audit/verify`` endpoint runs.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from triage.audit.models import Checkpoint
from triage.audit.repository import AuditLog, audit_log_for
from triage.config import get_settings
from triage.db.migrate import migrate
from triage.db.pool import configure_event_loop, connect
from triage.logging import configure_logging, get_logger

log = get_logger(__name__)


def _log_for() -> AuditLog:
    settings = get_settings()
    return audit_log_for(settings.database_url)


async def cmd_migrate() -> int:
    settings = get_settings()
    if not settings.database_url:
        print("no DATABASE_URL configured", file=sys.stderr)
        return 2
    async with connect(settings.database_url) as conn:
        applied = await migrate(conn)
    if applied:
        for name in applied:
            print(f"applied {name}")
    else:
        print("already up to date")
    return 0


def _load_checkpoint(path: str) -> Checkpoint:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return Checkpoint.model_validate(data)


async def cmd_verify(checkpoint_path: str | None, as_json: bool) -> int:
    audit = _log_for()
    try:
        checkpoint = _load_checkpoint(checkpoint_path) if checkpoint_path else None
        if checkpoint is None:
            # Fall back to the newest checkpoint the database holds. Weaker -
            # an attacker with write access could edit it - so the file is
            # still the control, and this is the convenience.
            checkpoint = await audit.latest_checkpoint()
            source = "database" if checkpoint else "none"
        else:
            source = checkpoint_path or "file"

        result = await audit.verify(checkpoint=checkpoint)
        count = await audit.count()
    finally:
        await audit.close()

    if as_json:
        print(json.dumps({**result.as_dict(), "checkpoint_source": source}, indent=2))
        return 0 if result.ok else 1

    print(f"entries checked : {result.checked} (of {count} in the log)")
    print(f"head            : {result.head_hash[:16] if result.head_hash else '(none)'}...")
    print(f"checkpoint      : {source}")
    if checkpoint is not None:
        print(f"  expected head : {checkpoint.head_hash[:16]}... at seq {checkpoint.seq}")
    if result.ok:
        print("RESULT          : INTACT")
        return 0

    print(f"RESULT          : TAMPERED  ({result.reason})")
    print(f"  {result.detail}")
    if result.first_bad_seq is not None:
        print(f"  first bad entry : seq {result.first_bad_seq}")
    if result.first_bad_hash:
        print(f"  its hash        : {result.first_bad_hash[:16]}...")
    return 1


async def cmd_checkpoint(out: str | None, note: str) -> int:
    audit = _log_for()
    try:
        checkpoint = await audit.save_checkpoint(note)
    except ValueError as exc:
        print(f"cannot checkpoint: {exc}", file=sys.stderr)
        return 2
    finally:
        await audit.close()

    payload = json.dumps(checkpoint.as_dict(), indent=2)
    if out:
        Path(out).write_text(payload + "\n", encoding="utf-8")
        print(f"checkpoint written to {out}")
    print(payload)
    print()
    print(f"fingerprint: {checkpoint.fingerprint}")
    print(
        "Keep a copy somewhere the database role cannot write. Without an "
        "external copy, a truncated tail cannot be detected."
    )
    return 0


async def cmd_tail(limit: int, incident: str | None) -> int:
    audit = _log_for()
    try:
        entries = await audit.entries(limit=limit, incident_id=incident)
        total = await audit.count()
    finally:
        await audit.close()
    if not entries:
        print("the audit log is empty")
        return 0
    for entry in entries:
        print(entry.summary_line())
    print()
    print(f"{len(entries)} of {total} entries")
    return 0


async def cmd_show(seq: int) -> int:
    audit = _log_for()
    try:
        entries = await audit.entries(limit=1, offset=seq)
    finally:
        await audit.close()
    match = next((e for e in entries if e.seq == seq), None)
    if match is None:
        print(f"no entry at seq {seq}", file=sys.stderr)
        return 2
    print(json.dumps(match.model_dump(mode="json"), indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m triage.audit",
        description="Inspect and verify the append-only audit log.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("migrate", help="apply pending migrations")

    verify = sub.add_parser("verify", help="walk the chain and report the first break")
    verify.add_argument(
        "--checkpoint",
        metavar="FILE",
        help="a checkpoint file to compare the head against (detects a cut tail)",
    )
    verify.add_argument("--json", action="store_true", help="machine-readable output")

    checkpoint = sub.add_parser("checkpoint", help="export the current head hash")
    checkpoint.add_argument("--out", metavar="FILE", help="write the checkpoint here")
    checkpoint.add_argument("--note", default="", help="why this checkpoint was taken")

    tail = sub.add_parser("tail", help="show recent entries")
    tail.add_argument("--limit", type=int, default=20)
    tail.add_argument("--incident", help="only entries for this incident")

    show = sub.add_parser("show", help="print one entry in full")
    show.add_argument("seq", type=int)

    return parser


def main(argv: list[str] | None = None) -> int:
    configure_event_loop()
    args = build_parser().parse_args(argv)
    configure_logging(get_settings().log_level)

    if args.command == "migrate":
        return asyncio.run(cmd_migrate())
    if args.command == "verify":
        return asyncio.run(cmd_verify(args.checkpoint, args.json))
    if args.command == "checkpoint":
        return asyncio.run(cmd_checkpoint(args.out, args.note))
    if args.command == "tail":
        return asyncio.run(cmd_tail(args.limit, args.incident))
    if args.command == "show":
        return asyncio.run(cmd_show(args.seq))
    return 2  # pragma: no cover - argparse requires a command


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
