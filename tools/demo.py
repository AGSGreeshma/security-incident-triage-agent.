#!/usr/bin/env python
"""One command from nothing to a console with triaged, planned incidents.

    python tools/demo.py                 full run from clean state
    python tools/demo.py --keep-state    don't wipe first; replay on top
    python tools/demo.py --live          triage through the gateway (costs money)
    python tools/demo.py --reset         wipe back to clean state and stop
    python tools/demo.py --log           save a transcript under docs/rehearsals

Every step prints what it is doing and how long it took, so a rehearsal
transcript is also the evidence that the demo ran.

Two things are deliberate and worth reading before changing them:

**The reset wipes volumes, it does not delete rows.** The audit log is
append-only and the database enforces that: ``UPDATE`` and ``DELETE`` are
revoked on ``audit_log`` and a trigger raises on either. A "reset" that needed
those rights back would be a hole cut in the one guarantee this system makes
about its own record. So clean state means ``docker compose down -v`` - a new
volume, a new genesis entry - and the gate is never softened for a demo.
See DECISIONS D84.

**The replay runs with ``--no-rebase``.** Rebasing shifts the dataset's
timestamps onto now so the queue looks live; at any speed above 1x that also
compresses the gaps between alerts, and the correlator links on a 30-minute
window of *event* time. Rebased at 1000x, an attack spanning an hour arrives
inside four seconds and everything links to everything. The demo keeps the
dataset's own clock. See DECISIONS D29.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import secrets
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:  # pragma: no cover - script bootstrap
    sys.path.insert(0, str(REPO_ROOT / "src"))

from triage.db.pool import configure_event_loop  # noqa: E402

#: The profiles that bring up everything, console included.
PROFILES = ("correlate", "console")

#: Credentials the demo needs and will generate if .env has none. These are
#: local demo tokens for an API bound to 127.0.0.1 - never provider keys,
#: which this script neither reads nor prints.
DEMO_CREDENTIALS = (
    ("API_ANALYST_TOKEN", "reads incidents; cannot approve anything"),
    ("API_APPROVAL_TOKEN", "approves ordinary containment"),
    ("API_SENIOR_TOKEN", "approves actions against protected assets"),
    ("CAPABILITY_SECRET", "signs execution tokens; never leaves the server"),
)

#: Secrets whose values must never be printed, whatever happens.
NEVER_PRINT = (
    "VIRUSTOTAL_API_KEY",
    "ABUSEIPDB_API_KEY",
    "MISP_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "LITELLM_MASTER_KEY",
    "LANGFUSE_SECRET_KEY",
    "POSTGRES_PASSWORD",
)


def _python() -> str:
    """This interpreter, so the demo never picks a different environment."""
    return sys.executable


class Transcript:
    """Prints as it goes and keeps the lines, for the rehearsal log."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.started = time.monotonic()

    def say(self, text: str = "", *, logged: str | None = None) -> None:
        """Print a line, and keep it - or keep ``logged`` in its place.

        The demo prints credentials to the operator's terminal, because the
        operator needs them to sign in. It must not write them into a
        transcript that ends up committed, so the credential lines are kept
        redacted. One method, so there is no way to add a printing line that
        quietly forgets to redact.
        """
        print(text, flush=True)
        self.lines.append(text if logged is None else logged)

    def step(self, number: int, title: str) -> None:
        self.say()
        self.say(f"[{number}] {title}")
        self.say("-" * 72)

    def timing(self, title: str, seconds: float) -> None:
        self.say(f"    ... {title} in {seconds:.1f}s")

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def save(self, directory: Path, label: str, *, forbidden: Sequence[str] = ()) -> Path:
        """Write the transcript, after checking no secret slipped into it.

        Belt and braces over the redaction above: a transcript is a file
        somebody will commit, and the cost of being wrong once is a token in
        git history forever.
        """
        body = "\n".join(self.lines) + "\n"
        for secret in forbidden:
            if secret and secret in body:
                raise SystemExit(
                    "\n!! refusing to save the transcript: it contains a credential. "
                    "This is a bug in tools/demo.py, not something to work around."
                )
        directory.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(tz=UTC).strftime("%Y%m%d-%H%M%S")
        path = directory / f"{label}-{stamp}.log"
        path.write_text(body, encoding="utf-8")
        return path


@dataclass
class Outcome:
    """What the run produced, for the summary at the end."""

    alerts: int = 0
    incidents: int = 0
    triaged: int = 0
    planned: int = 0
    multi_alert: list[str] = field(default_factory=list)
    needs_action: list[str] = field(default_factory=list)
    timings: list[tuple[str, float]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Running things
# ---------------------------------------------------------------------------


def run(
    args: list[str],
    *,
    cwd: Path = REPO_ROOT,
    check: bool = True,
    quiet: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run a command, streaming nothing, returning its output."""
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        args,
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-12:]
        raise SystemExit(
            f"\n!! `{' '.join(args)}` exited {proc.returncode}\n   "
            + "\n   ".join(tail)
        )
    if not quiet and proc.returncode != 0:
        print(f"   (non-fatal: {' '.join(args)} exited {proc.returncode})")
    return proc


def compose(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    cmd = ["docker", "compose"]
    for profile in PROFILES:
        cmd += ["--profile", profile]
    return run([*cmd, *args], check=check)


# ---------------------------------------------------------------------------
# Credentials
# ---------------------------------------------------------------------------


def read_env_file(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        values[key.strip()] = value.strip().strip("\"'")
    return values


def ensure_credentials(transcript: Transcript, *, write: bool) -> dict[str, str]:
    """Make sure the demo's own credentials exist, generating any that don't.

    Only ever appends, and only keys that are missing or empty: an existing
    token is never rewritten, because something may already be holding it.
    Provider keys are not touched and not read.
    """
    env_path = REPO_ROOT / ".env"
    existing = read_env_file(env_path)
    missing = [
        (key, note)
        for key, note in DEMO_CREDENTIALS
        if not (os.environ.get(key) or existing.get(key))
    ]
    if missing and not write:
        transcript.say("    these are missing from .env, and --no-write-env was given:")
        for key, note in missing:
            transcript.say(f"      {key}   # {note}")
        raise SystemExit("\n!! add them, or rerun without --no-write-env")

    if missing:
        lines = [
            "",
            f"# Demo credentials, generated by tools/demo.py on "
            f"{datetime.now(tz=UTC).date().isoformat()}.",
            "# Local to this machine, for an API bound to 127.0.0.1. Rotate or",
            "# remove before this repo goes anywhere near a real network.",
        ]
        for key, note in missing:
            lines.append(f"{key}={secrets.token_urlsafe(24)}  # {note}")
        with env_path.open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        transcript.say(
            f"    generated {len(missing)} demo credential(s) into .env: "
            + ", ".join(key for key, _ in missing)
        )
        existing = read_env_file(env_path)

    resolved = {
        key: os.environ.get(key) or existing.get(key, "") for key, _ in DEMO_CREDENTIALS
    }
    for key in NEVER_PRINT:
        resolved.pop(key, None)
    return resolved


# ---------------------------------------------------------------------------
# Waiting for things
# ---------------------------------------------------------------------------


async def wait_for(
    label: str,
    probe,  # noqa: ANN001 - async callable returning (ok, detail)
    *,
    transcript: Transcript,
    timeout: float,
    interval: float = 2.0,
) -> None:
    """Poll until the probe says yes, or give up loudly."""
    started = time.monotonic()
    last = ""
    while time.monotonic() - started < timeout:
        try:
            ok, detail = await probe()
        except Exception as exc:  # noqa: BLE001 - a service not up yet raises
            ok, detail = False, f"{type(exc).__name__}"
        last = detail
        if ok:
            transcript.timing(f"{label}: {detail}", time.monotonic() - started)
            return
        await asyncio.sleep(interval)
    raise SystemExit(
        f"\n!! gave up waiting for {label} after {timeout:.0f}s (last: {last})"
    )


async def http_ok(url: str) -> tuple[bool, str]:
    import aiohttp

    timeout = aiohttp.ClientTimeout(total=4)
    async with aiohttp.ClientSession(timeout=timeout) as session:  # noqa: SIM117
        async with session.get(url) as response:
            return response.status < 500, f"HTTP {response.status}"


# ---------------------------------------------------------------------------
# The steps
# ---------------------------------------------------------------------------


def step_reset(transcript: Transcript) -> float:
    """Clean state: new volumes, new genesis entry, nothing deleted."""
    started = time.monotonic()
    compose("down", "-v", "--remove-orphans", check=False)
    elapsed = time.monotonic() - started
    transcript.timing("volumes removed", elapsed)
    return elapsed


def step_up(transcript: Transcript, *, build: bool) -> float:
    started = time.monotonic()
    args = ["up", "-d"]
    if build:
        args.append("--build")
    compose(*args)
    elapsed = time.monotonic() - started
    transcript.timing("containers started", elapsed)
    return elapsed


def step_migrate(transcript: Transcript) -> float:
    started = time.monotonic()
    for module, label in (
        ("triage.correlate", "incidents"),
        ("triage.assess", "triage results"),
        ("triage.audit", "audit chain and containment"),
    ):
        run([_python(), "-m", module, "migrate"])
        transcript.say(f"    migrated: {label}")
    elapsed = time.monotonic() - started
    transcript.timing("schema ready", elapsed)
    return elapsed


def step_replay(transcript: Transcript, *, speed: float) -> float:
    started = time.monotonic()
    proc = run(
        [
            _python(),
            "replay.py",
            "--file",
            "data/alerts.ndjson",
            "--speed",
            str(speed),
            "--no-rebase",
        ]
    )
    for line in (proc.stdout or "").strip().splitlines()[-3:]:
        transcript.say(f"    {line}")
    elapsed = time.monotonic() - started
    transcript.timing("replay finished", elapsed)
    return elapsed


def step_triage(transcript: Transcript, *, live: bool) -> tuple[float, str]:
    started = time.monotonic()
    args = [_python(), "-m", "triage.assess", "run", "--multi-only"]
    if live:
        args.append("--live")
    proc = run(args)
    summary = ""
    for line in (proc.stdout or "").strip().splitlines():
        if line.startswith(("triaged", "audit:", "cost")):
            transcript.say(f"    {line}")
            summary = line
    elapsed = time.monotonic() - started
    transcript.timing("triage done", elapsed)
    return elapsed, summary


def step_plan(transcript: Transcript, *, live: bool) -> float:
    started = time.monotonic()
    args = [_python(), "-m", "triage.respond", "worker", "--once"]
    if live:
        args.append("--live")
    proc = run(args)
    for line in (proc.stdout or "").strip().splitlines()[-4:]:
        transcript.say(f"    {line}")
    elapsed = time.monotonic() - started
    transcript.timing("planning done", elapsed)
    return elapsed


# ---------------------------------------------------------------------------
# Reading the result back
# ---------------------------------------------------------------------------


async def probe_alerts(expected: int):  # noqa: ANN201
    from triage.config import get_settings
    from triage.store.opensearch import OpenSearchAlertStore

    settings = get_settings()

    async def probe() -> tuple[bool, str]:
        store = OpenSearchAlertStore(
            settings.opensearch_url, settings.opensearch_alerts_index
        )
        try:
            count = await store.count()
        finally:
            await store.close()
        return count >= expected, f"{count} alerts indexed"

    return probe


async def probe_incidents(minimum: int):  # noqa: ANN201
    from triage.config import get_settings
    from triage.correlate.repository import repository_for

    settings = get_settings()

    async def probe() -> tuple[bool, str]:
        repo = repository_for(settings.database_url)
        try:
            incidents = await repo.list_incidents(limit=200)
        finally:
            await repo.close()
        multi = [i for i in incidents if len(i.alert_ids) > 1]
        return len(multi) >= minimum, f"{len(incidents)} incidents, {len(multi)} multi-alert"

    return probe


async def read_outcome(outcome: Outcome) -> None:
    """Fill in the summary from the stores, not from what the steps printed."""
    from triage.assess.repository import triage_repository_for
    from triage.config import get_settings
    from triage.correlate.repository import repository_for
    from triage.respond.repository import plan_repository_for
    from triage.store.opensearch import OpenSearchAlertStore

    settings = get_settings()
    store = OpenSearchAlertStore(settings.opensearch_url, settings.opensearch_alerts_index)
    incidents_repo = repository_for(settings.database_url)
    triage_repo = triage_repository_for(settings.database_url)
    plans_repo = plan_repository_for(settings.database_url)
    try:
        outcome.alerts = await store.count()
        incidents = await incidents_repo.list_incidents(limit=200)
        outcome.incidents = len(incidents)
        outcome.multi_alert = [i.id for i in incidents if len(i.alert_ids) > 1]
        results = await triage_repo.list_results(limit=200)
        outcome.triaged = len(results)
        outcome.needs_action = sorted(
            {r.incident_id for r in results if r.decision.value == "needs_action"}
        )
        planned = 0
        for incident_id in outcome.needs_action:
            if await plans_repo.latest_plan(incident_id) is not None:
                planned += 1
        outcome.planned = planned
    finally:
        await store.close()
        await incidents_repo.close()
        await triage_repo.close()
        await plans_repo.close()


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def print_summary(
    transcript: Transcript,
    outcome: Outcome,
    credentials: dict[str, str],
    *,
    live: bool,
) -> None:
    console_port = os.environ.get("CONSOLE_PORT", "3001")
    api_port = os.environ.get("API_PORT", "8080")
    transcript.say()
    transcript.say("=" * 72)
    transcript.say("  READY")
    transcript.say("=" * 72)
    transcript.say()
    transcript.say(f"  alerts ingested:     {outcome.alerts}")
    transcript.say(
        f"  incidents:           {outcome.incidents} "
        f"({len(outcome.multi_alert)} with more than one alert)"
    )
    transcript.say(f"  triaged:             {outcome.triaged}"
                   f"   ({'gateway' if live else 'deterministic fake model'})")
    transcript.say(
        f"  plans proposed:      {outcome.planned} of "
        f"{len(outcome.needs_action)} needs_action incidents"
    )
    transcript.say()
    transcript.say(f"  console:   http://127.0.0.1:{console_port}")
    transcript.say(f"  API:       http://127.0.0.1:{api_port}/docs")
    transcript.say()
    transcript.say("  sign in with the analyst token. It reads; it cannot approve.")
    for key, note in DEMO_CREDENTIALS:
        if key == "CAPABILITY_SECRET":
            transcript.say(f"    {key:<20} (not shown - it signs execution tokens)")
            continue
        transcript.say(
            f"    {key:<20} {credentials.get(key, '')}",
            logged=f"    {key:<20} <redacted: read it from .env>",
        )
        transcript.say(f"    {'':<20} {note}")
    transcript.say()
    transcript.say("  No provider API key is printed here, and none is needed for")
    transcript.say("  the default run: triage uses the deterministic fake model.")
    if outcome.needs_action:
        transcript.say()
        transcript.say("  incidents with containment to approve:")
        for incident_id in outcome.needs_action:
            transcript.say(f"    http://127.0.0.1:{console_port}/incidents/{incident_id}")
    transcript.say()
    transcript.say("  timings:")
    for label, seconds in outcome.timings:
        transcript.say(f"    {label:<28} {seconds:6.1f}s")
    transcript.say(f"    {'TOTAL':<28} {transcript.elapsed:6.1f}s")
    transcript.say()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


async def demo(args: argparse.Namespace) -> int:
    transcript = Transcript()
    outcome = Outcome()
    transcript.say("=" * 72)
    transcript.say("  SECURITY INCIDENT TRIAGE - demo")
    transcript.say(f"  {datetime.now(tz=UTC).isoformat()}")
    transcript.say("=" * 72)

    transcript.step(1, "credentials")
    credentials = ensure_credentials(transcript, write=not args.no_write_env)
    transcript.say("    present: " + ", ".join(k for k, v in credentials.items() if v))

    if not args.keep_state:
        transcript.step(2, "clean state (volumes removed, nothing deleted)")
        outcome.timings.append(("reset", step_reset(transcript)))
    else:
        transcript.step(2, "keeping existing state")

    transcript.step(3, "starting the stack")
    outcome.timings.append(("docker compose up", step_up(transcript, build=args.build)))

    transcript.step(4, "waiting for the services")
    started = time.monotonic()
    await wait_for(
        "opensearch",
        lambda: http_ok("http://127.0.0.1:9200/_cluster/health"),
        transcript=transcript,
        timeout=180,
    )
    await wait_for(
        "the API",
        lambda: http_ok(f"http://127.0.0.1:{os.environ.get('API_PORT', '8080')}/healthz"),
        transcript=transcript,
        timeout=180,
    )
    await wait_for(
        "the console",
        lambda: http_ok(f"http://127.0.0.1:{os.environ.get('CONSOLE_PORT', '3001')}/login"),
        transcript=transcript,
        timeout=180,
    )
    outcome.timings.append(("services healthy", time.monotonic() - started))

    transcript.step(5, "schema")
    outcome.timings.append(("migrations", step_migrate(transcript)))

    transcript.step(6, f"replaying the attack at {args.speed}x, keeping its own clock")
    outcome.timings.append(("replay", step_replay(transcript, speed=args.speed)))

    transcript.step(7, "waiting for ingest and correlation")
    started = time.monotonic()
    await wait_for(
        "alerts in OpenSearch",
        await probe_alerts(args.expect_alerts),
        transcript=transcript,
        timeout=180,
    )
    await wait_for(
        "incidents in Postgres",
        await probe_incidents(args.expect_incidents),
        transcript=transcript,
        timeout=180,
    )
    outcome.timings.append(("ingest and correlate", time.monotonic() - started))

    transcript.step(8, "triage" + (" (live, through the gateway)" if args.live else ""))
    elapsed, _ = step_triage(transcript, live=args.live)
    outcome.timings.append(("triage", elapsed))

    transcript.step(9, "containment plans (proposed and dry-run only)")
    outcome.timings.append(("plan", step_plan(transcript, live=args.live)))

    await read_outcome(outcome)
    print_summary(transcript, outcome, credentials, live=args.live)

    if args.log:
        path = transcript.save(
            REPO_ROOT / "docs" / "rehearsals",
            args.label,
            forbidden=[v for v in credentials.values() if v],
        )
        print(f"  transcript: {path}")
    return 0


def reset_only(args: argparse.Namespace) -> int:
    transcript = Transcript()
    transcript.say("Removing the stack and its volumes.")
    transcript.say("")
    transcript.say("This is a volume reset, not a row delete: the audit log is")
    transcript.say("append-only and the database enforces it. Clean state means a")
    transcript.say("new volume and a new genesis entry - the gate is never softened.")
    transcript.say("")
    if not args.yes:
        answer = input("Wipe alerts, incidents, verdicts, plans and the audit chain? [y/N] ")
        if answer.strip().lower() not in {"y", "yes"}:
            transcript.say("Nothing was changed.")
            return 1
    step_reset(transcript)
    transcript.say("Clean. `make demo` brings it back up.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--reset", action="store_true", help="wipe to clean state and stop")
    parser.add_argument("--yes", action="store_true", help="skip the reset confirmation")
    parser.add_argument("--keep-state", action="store_true", help="do not wipe first")
    parser.add_argument("--no-build", dest="build", action="store_false", help="skip --build")
    parser.add_argument("--live", action="store_true", help="triage through the gateway")
    parser.add_argument("--speed", type=float, default=1000.0, help="replay speed multiplier")
    parser.add_argument("--expect-alerts", type=int, default=50)
    parser.add_argument("--expect-incidents", type=int, default=3)
    parser.add_argument(
        "--no-write-env",
        action="store_true",
        help="fail instead of generating missing demo credentials",
    )
    parser.add_argument("--log", action="store_true", help="save a transcript")
    parser.add_argument("--label", default="rehearsal", help="transcript filename prefix")
    return parser


def main(argv: list[str] | None = None) -> int:
    # psycopg's async mode refuses to run on Windows' default Proactor loop,
    # and this script reads Postgres directly to check its own work.
    configure_event_loop()
    args = build_parser().parse_args(argv)
    if args.reset:
        return reset_only(args)
    return asyncio.run(demo(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
