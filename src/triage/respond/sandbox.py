"""The simulated target.

Nothing in this system touches a real firewall, EDR console or identity
provider. Every containment action is applied to a ``Sandbox``, which records
what it was asked to do and keeps an in-memory model of the resulting state.

This is not a stub standing in for a missing integration. It is the deliberate
end of the line: the milestone's scope is "propose containment as a dry run
that a human approves", and an agent that can reach a production firewall is
a different risk conversation. When a real connector is added it goes behind
the same tool signatures, and the approval gate in front of them does not
change.

The sandbox is also what makes reversibility testable: ``block_ip`` claims to
be reversible, and here that claim is checkable - the block can be lifted and
the state returns.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from triage.logging import get_logger

log = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class SandboxRecord:
    """One thing the sandbox was asked to do."""

    at: datetime
    tool: str
    target: str
    arguments: dict[str, Any]
    plan_hash: str
    approval_id: str
    reverted: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "at": self.at.isoformat(),
            "tool": self.tool,
            "target": self.target,
            "plan_hash": self.plan_hash,
            "approval_id": self.approval_id,
            "reverted": self.reverted,
        }


@dataclass
class SandboxState:
    """The world, as the sandbox models it."""

    blocked_ips: set[str] = field(default_factory=set)
    isolated_hosts: set[str] = field(default_factory=set)
    disabled_users: set[str] = field(default_factory=set)
    revoked_sessions: dict[str, int] = field(default_factory=dict)

    def snapshot(self) -> dict[str, Any]:
        return {
            "blocked_ips": sorted(self.blocked_ips),
            "isolated_hosts": sorted(self.isolated_hosts),
            "disabled_users": sorted(self.disabled_users),
            "revoked_sessions": dict(sorted(self.revoked_sessions.items())),
        }

    @property
    def empty(self) -> bool:
        return not (
            self.blocked_ips
            or self.isolated_hosts
            or self.disabled_users
            or self.revoked_sessions
        )


class Sandbox:
    """Records containment actions against a simulated environment."""

    #: A rough count of what each action touches, used to report blast radius
    #: without pretending to know a real estate's topology. The numbers are
    #: the dataset's, and the point of reporting them is that an analyst sees
    #: "this isolates one workstation" next to "this disables an account used
    #: by 3 services".
    SESSIONS_PER_USER = 3

    def __init__(self) -> None:
        self.state = SandboxState()
        self.records: list[SandboxRecord] = []

    # -- actions ------------------------------------------------------------

    def block_ip(
        self, ip: str, *, plan_hash: str, approval_id: str, **extra: Any
    ) -> dict[str, Any]:
        already = ip in self.state.blocked_ips
        self.state.blocked_ips.add(ip)
        self._record("block_ip", ip, {"ip": ip, **extra}, plan_hash, approval_id)
        return {"blocked": True, "already_blocked": already, "target": ip}

    def isolate_host(
        self, hostname: str, *, plan_hash: str, approval_id: str, **extra: Any
    ) -> dict[str, Any]:
        already = hostname in self.state.isolated_hosts
        self.state.isolated_hosts.add(hostname)
        self._record(
            "isolate_host", hostname, {"hostname": hostname, **extra}, plan_hash, approval_id
        )
        return {"isolated": True, "already_isolated": already, "target": hostname}

    def disable_user(
        self, username: str, *, plan_hash: str, approval_id: str, **extra: Any
    ) -> dict[str, Any]:
        already = username in self.state.disabled_users
        self.state.disabled_users.add(username)
        self._record(
            "disable_user", username, {"username": username, **extra}, plan_hash, approval_id
        )
        return {"disabled": True, "already_disabled": already, "target": username}

    def revoke_sessions(
        self, username: str, *, plan_hash: str, approval_id: str, **extra: Any
    ) -> dict[str, Any]:
        count = self.SESSIONS_PER_USER
        self.state.revoked_sessions[username] = (
            self.state.revoked_sessions.get(username, 0) + count
        )
        self._record(
            "revoke_sessions", username, {"username": username, **extra}, plan_hash, approval_id
        )
        return {"revoked": True, "sessions_revoked": count, "target": username}

    # -- reversal -----------------------------------------------------------

    def revert(self, tool: str, target: str) -> bool:
        """Undo one action, where the action is reversible.

        ``revoke_sessions`` is not here on purpose: a revoked session cannot
        be un-revoked. The user signs in again, which is a new session, not
        the old one restored.
        """
        if tool == "block_ip":
            self.state.blocked_ips.discard(target)
        elif tool == "isolate_host":
            self.state.isolated_hosts.discard(target)
        elif tool == "disable_user":
            self.state.disabled_users.discard(target)
        else:
            return False
        # ``replace`` rather than reconstructing from ``__dict__``: the record
        # is a slotted dataclass and has no ``__dict__`` to copy.
        self.records = [
            replace(record, reverted=True)
            if (record.tool == tool and record.target == target)
            else record
            for record in self.records
        ]
        return True

    # -- inspection ---------------------------------------------------------

    def _record(
        self,
        tool: str,
        target: str,
        arguments: dict[str, Any],
        plan_hash: str,
        approval_id: str,
    ) -> None:
        self.records.append(
            SandboxRecord(
                at=datetime.now(tz=UTC),
                tool=tool,
                target=target,
                arguments=arguments,
                plan_hash=plan_hash,
                approval_id=approval_id,
            )
        )
        log.info(
            "sandbox_action",
            tool=tool,
            target=target,
            plan_hash=plan_hash[:12],
            approval_id=approval_id,
        )

    def actions_for(self, plan_hash: str) -> list[SandboxRecord]:
        return [r for r in self.records if r.plan_hash == plan_hash]

    def was_touched(self, target: str) -> bool:
        return any(r.target == target for r in self.records)

    def reset(self) -> None:
        self.state = SandboxState()
        self.records.clear()

    def report(self) -> Sequence[str]:
        """Human-readable, for the CLI and the demo."""
        if not self.records:
            return ["(the sandbox recorded nothing: no action has been executed)"]
        lines = [f"{len(self.records)} action(s) recorded against the simulated environment:"]
        for record in self.records:
            flag = "  [reverted]" if record.reverted else ""
            lines.append(
                f"  {record.at:%H:%M:%S}  {record.tool:<16} {record.target}{flag}"
            )
        lines.append("")
        lines.append("resulting simulated state:")
        for key, value in self.state.snapshot().items():
            if value:
                lines.append(f"  {key}: {value}")
        return lines


#: The process-wide sandbox. A single instance so the MCP server, the executor
#: and a test all see the same simulated world.
_SANDBOX = Sandbox()


def get_sandbox() -> Sandbox:
    return _SANDBOX


def set_sandbox(sandbox: Sandbox) -> None:
    """Swap the sandbox. For tests, and for a per-run isolated environment."""
    global _SANDBOX
    _SANDBOX = sandbox
