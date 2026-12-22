#!/usr/bin/env python
"""The two failure paths, scripted so they can be run on stage.

    python tools/demo_failure.py intel                threat intel blocked
    python tools/demo_failure.py intel --restore       put it back
    python tools/demo_failure.py gateway              the LLM gateway down
    python tools/demo_failure.py gateway --restore     put it back

Each mode prints the verdict before, breaks one thing, re-triages the same
incident through the ordinary pipeline, and prints the verdict after, so the
audience sees a number move rather than a claim that it would.

**intel** points VirusTotal and AbuseIPDB at a fetcher that times out. The
request path is otherwise untouched: the real timeout and retry run, the
breaker trips, each record comes back ``unknown`` carrying its reason, and
triage takes the confidence penalty and flags the incident "enrichment
incomplete". Nothing is mocked downstream of the fetch.

**gateway** stops the LiteLLM container, so the model call fails at the
socket. Triage cannot produce a verdict without a model, so it routes to
``needs_human`` with the reason written down, which is the behaviour the brief
asks for: a model that cannot answer must not become a silent auto-close.

Both leave the audit chain intact and neither touches the approval gate. The
restore re-triages with the deterministic fake model, which costs nothing.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:  # pragma: no cover - script bootstrap
    sys.path.insert(0, str(REPO_ROOT / "src"))

from triage.db.pool import configure_event_loop  # noqa: E402

#: Where the script remembers what it broke, so --restore puts back the same
#: incident. Without it the picker would choose by "busiest needs_action",
#: which the break itself has just changed - and the restore would wander off
#: to a different incident. Gitignored.
STATE_PATH = REPO_ROOT / ".demo-state.json"

#: The container the gateway runs in, from docker-compose.yml.
GATEWAY_CONTAINER = "triage-litellm"

#: Sources to knock over for the intel demo. Two, not one, so the incident
#: loses both its reputation signals and the penalty is unmistakable.
INTEL_SOURCES = ("virustotal", "abuseipdb")

RULE = "-" * 72


def say(text: str = "") -> None:
    print(text, flush=True)


def run(
    args: list[str],
    *,
    check: bool = True,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        args,
        cwd=REPO_ROOT,
        check=False,
        env={**os.environ, **(env or {})} if env else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-10:]
        raise SystemExit(
            f"\n!! `{' '.join(args)}` exited {proc.returncode}\n   " + "\n   ".join(tail)
        )
    return proc


def remember(mode: str, incident_id: str) -> None:
    state = load_state()
    state[mode] = incident_id
    STATE_PATH.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def load_state() -> dict[str, str]:
    try:
        loaded = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def forget(mode: str) -> None:
    state = load_state()
    state.pop(mode, None)
    STATE_PATH.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


async def pick_incident(explicit: str | None, *, mode: str, restoring: bool) -> str:
    """The incident to break, or the one this script broke last time.

    On restore the remembered incident wins: breaking it changed the very
    thing the picker sorts on, so re-picking would restore something else.
    """
    if explicit:
        return explicit
    if restoring:
        remembered = load_state().get(mode)
        if remembered:
            return remembered
        say("  (nothing remembered; picking the busiest incident)")
    return await _busiest()


async def _busiest() -> str:
    """The busiest incident that needs action, or just the busiest."""
    from triage.assess.repository import triage_repository_for
    from triage.config import get_settings
    from triage.correlate.repository import repository_for

    settings = get_settings()
    incidents_repo = repository_for(settings.database_url)
    triage_repo = triage_repository_for(settings.database_url)
    try:
        incidents = await incidents_repo.list_incidents(limit=200)
        results = {r.incident_id: r for r in await triage_repo.list_results(limit=200)}
    finally:
        await incidents_repo.close()
        await triage_repo.close()

    candidates = [
        incident
        for incident in incidents
        if len(incident.alert_ids) > 1
        and results.get(incident.id)
        and results[incident.id].decision.value == "needs_action"
    ]
    if not candidates:
        candidates = [i for i in incidents if len(i.alert_ids) > 1]
    if not candidates:
        raise SystemExit(
            "\n!! no multi-alert incident to demonstrate on. Run `make demo` first."
        )
    candidates.sort(key=lambda i: len(i.alert_ids), reverse=True)
    return candidates[0].id


async def verdict(incident_id: str) -> dict[str, object]:
    """What the store currently says about this incident."""
    from triage.assess.repository import triage_repository_for
    from triage.config import get_settings

    settings = get_settings()
    repo = triage_repository_for(settings.database_url)
    try:
        result = await repo.latest_for(incident_id)
    finally:
        await repo.close()
    if result is None:
        return {"decision": "(not triaged)"}
    return {
        "decision": result.decision.value,
        "severity": result.severity.value,
        "confidence": result.confidence,
        "model_confidence": result.model_confidence,
        "penalty": result.confidence_penalty,
        "enrichment_complete": result.enrichment_complete,
        "failed_sources": list(result.failed_sources),
        "reason": result.reason or "",
        "failure": result.failure.value if result.failure else "",
        "citations": len(result.evidence),
    }


def show(title: str, state: dict[str, object]) -> None:
    say(f"  {title}")
    for key, value in state.items():
        if value == "" or value == []:
            continue
        say(f"    {key:<22} {value}")


def retriage(
    incident_id: str,
    *,
    fail_sources: tuple[str, ...] = (),
    live: bool = False,
    cache: bool = True,
) -> None:
    args = [
        sys.executable,
        "-m",
        "triage.assess",
        "run",
        "--incident",
        incident_id,
    ]
    if live:
        args.append("--live")
    for source in fail_sources:
        args += ["--fail-source", source]
    env = None if cache else {"INTEL_CACHE_ENABLED": "false"}
    proc = run(args, check=False, env=env)
    for line in (proc.stdout or "").strip().splitlines():
        if line.startswith(("triaged", "audit:", "needs_human", "cost")):
            say(f"    {line}")


# ---------------------------------------------------------------------------
# intel
# ---------------------------------------------------------------------------


async def intel_demo(args: argparse.Namespace) -> int:
    incident_id = await pick_incident(args.incident, mode="intel", restoring=args.restore)
    say(RULE)
    say("  FAILURE PATH: the threat-intel sources are blocked")
    say(RULE)
    say(f"  incident: {incident_id}")
    say()
    show("before", await verdict(incident_id))
    say()

    if args.restore:
        say("  restoring: re-triaging with every source reachable")
        retriage(incident_id)
        say()
        show("after", await verdict(incident_id))
        say()
        say("  The badge clears and the confidence returns to the model's own figure.")
        forget("intel")
        return 0

    say(f"  blocking: {', '.join(INTEL_SOURCES)} (every lookup times out)")
    say("  and bypassing the Redis cache, because the cache is the first line")
    say("  of defence and would absorb a short outage. This is what the second")
    say("  line looks like: the outage outlasts the cached answers.")
    retriage(incident_id, fail_sources=INTEL_SOURCES, cache=False)
    say()
    after = await verdict(incident_id)
    show("after", after)
    say()

    if after.get("enrichment_complete") is True:
        say("  !! enrichment still reported complete. That is a bug, not a demo.")
        return 1

    say("  What to show in the console:")
    say(f"    - the queue row for {incident_id} now carries 'enrichment incomplete'")
    say("    - the incident header shows the confidence penalty, with the model's")
    say("      own figure beside the recorded one")
    say("    - the evidence panel names the sources that failed")
    say()
    say("  Put it back with:  make demo-intel-restore")
    remember("intel", incident_id)
    return 0


# ---------------------------------------------------------------------------
# gateway
# ---------------------------------------------------------------------------


def gateway_running() -> bool:
    proc = run(
        ["docker", "ps", "--filter", f"name={GATEWAY_CONTAINER}", "--format", "{{.Names}}"],
        check=False,
    )
    return GATEWAY_CONTAINER in (proc.stdout or "")


async def gateway_demo(args: argparse.Namespace) -> int:
    incident_id = await pick_incident(args.incident, mode="gateway", restoring=args.restore)
    say(RULE)
    say("  FAILURE PATH: the model gateway is unreachable")
    say(RULE)
    say(f"  incident: {incident_id}")
    say()
    show("before", await verdict(incident_id))
    say()

    if args.restore:
        say(f"  starting {GATEWAY_CONTAINER}")
        run(["docker", "start", GATEWAY_CONTAINER], check=False)
        say("  re-triaging with the deterministic fake model (costs nothing)")
        retriage(incident_id)
        say()
        show("after", await verdict(incident_id))
        say()
        say("  The verdict is back and the incident leaves the human queue.")
        forget("gateway")
        return 0

    if not gateway_running():
        say(f"  {GATEWAY_CONTAINER} is already stopped.")
    else:
        say(f"  stopping {GATEWAY_CONTAINER}")
        run(["docker", "stop", GATEWAY_CONTAINER], check=False)

    say("  asking for a verdict anyway, through the gateway")
    retriage(incident_id, live=True)
    say()
    after = await verdict(incident_id)
    show("after", after)
    say()

    if after.get("decision") != "needs_human":
        say("  !! expected needs_human. A model that cannot answer must never")
        say("     become a silent auto-close.")
        return 1

    say("  What to show in the console:")
    say(f"    - {incident_id} is now 'needs human' in the queue")
    say("    - the incident page gives the reason in words, not a stack trace")
    say("    - no containment was planned off a verdict nobody produced")
    say()
    say("  Put it back with:  make demo-gateway-restore")
    remember("gateway", incident_id)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("mode", choices=["intel", "gateway"])
    parser.add_argument("--incident", help="which incident (default: the busiest)")
    parser.add_argument("--restore", action="store_true", help="put it back")
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_event_loop()  # psycopg cannot use Windows' default loop
    args = build_parser().parse_args(argv)
    if args.mode == "intel":
        return asyncio.run(intel_demo(args))
    return asyncio.run(gateway_demo(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
