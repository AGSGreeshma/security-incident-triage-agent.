"""The `response` MCP server: containment tools, dry run only.

Exposes the four containment tools over stdio, plus two read-only helpers:

    block_ip(ip, reason, duration_minutes)
    isolate_host(hostname, reason, allow_management)
    disable_user(username, reason)
    revoke_sessions(username, reason)
    describe_tools()          what the registry holds
    sandbox_state()           what the simulated environment looks like

**Every tool on this server runs as a dry run, with no exception and no
parameter that changes it.** The server holds no capability issuer, so it has
nothing to mint a token with, and ``tools.run`` executes only against a token
that verifies. A model driving this server can describe containment in as much
detail as it likes and cannot cause any of it.

That is not a convention, it is the only behaviour available here. Execution
lives behind ``triage.respond.executor``, which is reached through the
approval API by an analyst, never over MCP.

Two further properties, shared with the `intel` server:

**No tool raises.** A bad argument returns a structured refusal. A containment
tool that throws can abort a response half-way through.

**Arguments are validated before use.** They originate in a model's output,
which originates in alert text, so they are untrusted; ``parse_arguments`` is
the one funnel and it runs before anything looks at a target.

Run it:
    python -m triage.respond.server
"""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer

from triage.config import get_settings
from triage.logging import configure_logging, get_logger
from triage.respond.protected import ProtectedAssets
from triage.respond.sandbox import Sandbox, get_sandbox
from triage.respond.tools import (
    TargetKind,
    ToolName,
    registry,
    run,
    tool_names,
)

log = get_logger(__name__)

INSTRUCTIONS = """\
Containment actions for a security incident, as DRY RUNS.

Nothing on this server executes. Every call returns what WOULD change, the
target, how reversible it is, and the blast radius - who and what it affects.
A human analyst reads those and decides. There is no argument, flag or tool
here that performs an action.

Use these to describe and compare options. Each result carries:

  would_change     one sentence an analyst can approve or refuse on
  reversibility    reversible | reversible_with_disruption | irreversible
  reversal         how to undo it, when that is possible
  blast_radius     scope: users, hosts, sessions, services affected
  protected        true when the target is a domain controller, critical
                   server, security tool or analyst account - those need
                   senior approval and should usually be proposed only when
                   nothing smaller will do
  executed         always false here

Prefer the smallest action that contains the incident, and prefer reversible
ones. Say in `reason` why the action is warranted; it is recorded.
"""

_sandbox: Sandbox | None = None
_assets: ProtectedAssets | None = None


def get_box() -> Sandbox:
    global _sandbox
    if _sandbox is None:
        _sandbox = get_sandbox()
    return _sandbox


def set_box(sandbox: Sandbox) -> None:
    """Inject a sandbox. Used by the tests and the demo script."""
    global _sandbox
    _sandbox = sandbox


def get_assets() -> ProtectedAssets:
    global _assets
    if _assets is None:
        _assets = ProtectedAssets.from_settings(get_settings())
    return _assets


def set_assets(assets: ProtectedAssets) -> None:
    global _assets
    _assets = assets


def _dry_run(tool: ToolName, arguments: dict[str, Any]) -> dict[str, Any]:
    """One tool call. Never raises, never executes.

    No ``token`` and no ``issuer`` are passed, and this server has neither to
    pass: that is what makes the dry run unconditional rather than a default.
    """
    result = run(tool, arguments, sandbox=get_box())
    protection = get_assets().check(result.target_kind, result.target)
    payload: dict[str, Any] = {
        "ok": result.ok,
        "tool": result.tool.value,
        "target": result.target,
        "target_kind": result.target_kind.value,
        "executed": result.executed,
        "would_change": result.would_change,
        "reversibility": result.reversibility.value,
        "reversal": result.reversal,
        "blast_radius": result.blast_radius,
        "protected": protection.protected,
    }
    if protection.protected:
        payload["protection"] = protection.as_dict()
        payload["needs_senior_approval"] = True
    if result.error:
        payload["error"] = result.error
    if result.executed:  # pragma: no cover - would be a defect in tools.run
        log.error(
            "response_server_executed",
            tool=result.tool.value,
            detail="a dry-run-only server reported an executed action",
        )
    return payload


server = MCPServer(
    name="response",
    instructions=INSTRUCTIONS,
    version="0.1.0",
)


@server.tool(
    name="block_ip",
    description=(
        "DRY RUN: describe blocking an IP address at the perimeter firewall. "
        "Returns what would change, reversibility and blast radius. Does not "
        "block anything."
    ),
)
async def block_ip(ip: str, reason: str, duration_minutes: int = 60) -> dict[str, Any]:
    return _dry_run(
        ToolName.BLOCK_IP,
        {"ip": ip, "reason": reason, "duration_minutes": duration_minutes},
    )


@server.tool(
    name="isolate_host",
    description=(
        "DRY RUN: describe isolating a host from the network via EDR. Returns "
        "what would change, reversibility and blast radius. Does not isolate "
        "anything."
    ),
)
async def isolate_host(
    hostname: str, reason: str, allow_management: bool = True
) -> dict[str, Any]:
    return _dry_run(
        ToolName.ISOLATE_HOST,
        {"hostname": hostname, "reason": reason, "allow_management": allow_management},
    )


@server.tool(
    name="disable_user",
    description=(
        "DRY RUN: describe disabling a user account in the directory. Returns "
        "what would change, reversibility and blast radius. Does not disable "
        "anything."
    ),
)
async def disable_user(username: str, reason: str) -> dict[str, Any]:
    return _dry_run(ToolName.DISABLE_USER, {"username": username, "reason": reason})


@server.tool(
    name="revoke_sessions",
    description=(
        "DRY RUN: describe revoking a user's active sessions and refresh "
        "tokens. Less disruptive than disabling the account, and does not stop "
        "a new sign-in with valid credentials. Does not revoke anything."
    ),
)
async def revoke_sessions(username: str, reason: str) -> dict[str, Any]:
    return _dry_run(ToolName.REVOKE_SESSIONS, {"username": username, "reason": reason})


@server.tool(
    name="describe_tools",
    description=(
        "List the containment tools, their target kinds and how reversible "
        "each is. Use this to see what is available before proposing a plan."
    ),
)
async def describe_tools() -> dict[str, Any]:
    return {
        "ok": True,
        "dry_run_only": True,
        "tools": [
            {
                "name": spec.name.value,
                "summary": spec.summary,
                "target_kind": spec.target_kind.value,
                "reversibility": spec.reversibility.value,
                "arguments": spec.argument_schema.get("properties", {}),
                "required": spec.argument_schema.get("required", []),
            }
            for spec in registry()
        ],
        "names": list(tool_names()),
    }


@server.tool(
    name="sandbox_state",
    description=(
        "The simulated environment's current state: which addresses, hosts "
        "and accounts an executed plan has already acted on. Read-only. There "
        "is no real network behind this."
    ),
)
async def sandbox_state() -> dict[str, Any]:
    box = get_box()
    return {
        "ok": True,
        "simulated": True,
        "state": box.state.snapshot(),
        "recorded_actions": len(box.records),
    }


@server.tool(
    name="check_protected",
    description=(
        "Is this target a protected asset - a domain controller, critical "
        "server, security tool, break-glass or analyst account? An action "
        "against one needs senior approval. Read-only."
    ),
)
async def check_protected(target: str, kind: str) -> dict[str, Any]:
    try:
        target_kind = TargetKind(kind.strip().lower())
    except ValueError:
        return {
            "ok": False,
            "error": "invalid_kind",
            "detail": f"kind must be one of {[k.value for k in TargetKind]}",
        }
    protection = get_assets().check(target_kind, target)
    return {"ok": True, "target": target, "kind": target_kind.value, **protection.as_dict()}


def main() -> None:
    configure_logging(get_settings().log_level)
    log.info(
        "response_server_starting",
        tools=list(tool_names()) + ["describe_tools", "sandbox_state", "check_protected"],
        dry_run_only=True,
    )
    server.run(transport="stdio")


if __name__ == "__main__":  # pragma: no cover
    main()
