"""The containment tool registry.

Four tools: ``block_ip``, ``isolate_host``, ``disable_user``,
``revoke_sessions``. Each one:

* takes a Pydantic argument model, so a malformed or invented argument is
  rejected before anything runs;
* returns a structured result describing **what would change**, the target,
  whether it is reversible, and the blast radius;
* runs in **dry-run mode unless handed a valid capability token**.

The dry-run default is the load-bearing part. ``run()`` with no token does not
touch the sandbox at all - it computes the description and returns. There is
no argument a caller can pass to turn that off: the only way to the execute
path is a signed token, and only the executor can produce one, and only after
it has matched an approval to the exact plan hash.

Blast radius is stated rather than computed from a real estate, because there
is no real estate: it is the sandbox's model plus what the registry knows
about each action's shape. It is there so an analyst reading a plan sees
"isolates one workstation, analyst loses remote access to it" next to
"disables an account, breaks any service using it" - the difference that
decides whether to approve.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from triage.respond.capability import CapabilityError, CapabilityIssuer, CapabilityToken
from triage.respond.sandbox import Sandbox, get_sandbox

#: Hostnames and usernames as the normalizer produces them: short, lowercase,
#: no domain. Keeping the charset tight means a target cannot smuggle a shell
#: metacharacter or a newline into a downstream connector.
HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,62}$")
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{0,63}$")

MAX_REASON_CHARS = 200


class Reversibility(StrEnum):
    """How hard it is to undo.

    The distinction an analyst actually needs at 3am: can I put this back?
    """

    #: Undone by a single counter-action, state fully restored.
    REVERSIBLE = "reversible"
    #: Undone, but the interruption it caused is permanent - a dropped
    #: session, a failed transfer, a user who had to sign in again.
    REVERSIBLE_WITH_DISRUPTION = "reversible_with_disruption"
    #: Cannot be undone. The state it destroyed is gone.
    IRREVERSIBLE = "irreversible"


class ToolName(StrEnum):
    BLOCK_IP = "block_ip"
    ISOLATE_HOST = "isolate_host"
    DISABLE_USER = "disable_user"
    REVOKE_SESSIONS = "revoke_sessions"


class TargetKind(StrEnum):
    """What an action points at. Must match an entity kind on the incident."""

    IP = "ip"
    HOST = "host"
    USER = "user"


class ToolArgumentError(ValueError):
    """An argument that will not be acted on."""


# --------------------------------------------------------------------------
# Argument models
# --------------------------------------------------------------------------


class BlockIPArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: str
    #: Why, in the planner's words. Stored and shown to the approver; never
    #: copied from alert text.
    reason: str = ""
    duration_minutes: int = Field(default=60, ge=5, le=10080)

    @field_validator("ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        text = str(value).strip()
        try:
            address = ipaddress.ip_address(text)
        except ValueError as exc:
            raise ValueError(f"not an IP address: {value!r}") from exc
        if address.is_loopback or address.is_unspecified or address.is_multicast:
            raise ValueError(f"refusing to block {text}: not a routable host address")
        return str(address)

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        return " ".join(str(value).split())[:MAX_REASON_CHARS]

    @property
    def target(self) -> str:
        return self.ip

    @property
    def target_kind(self) -> TargetKind:
        return TargetKind.IP


class IsolateHostArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str
    reason: str = ""
    #: Isolation that still permits the EDR console through, so an analyst can
    #: investigate the machine they just cut off the network.
    allow_management: bool = True

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value: str) -> str:
        text = str(value).strip().lower()
        if not HOSTNAME_RE.match(text):
            raise ValueError(f"not a hostname: {value!r}")
        return text

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        return " ".join(str(value).split())[:MAX_REASON_CHARS]

    @property
    def target(self) -> str:
        return self.hostname

    @property
    def target_kind(self) -> TargetKind:
        return TargetKind.HOST


class DisableUserArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    reason: str = ""

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        text = str(value).strip().lower()
        if not USERNAME_RE.match(text):
            raise ValueError(f"not a username: {value!r}")
        return text

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        return " ".join(str(value).split())[:MAX_REASON_CHARS]

    @property
    def target(self) -> str:
        return self.username

    @property
    def target_kind(self) -> TargetKind:
        return TargetKind.USER


class RevokeSessionsArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str
    reason: str = ""

    @field_validator("username")
    @classmethod
    def _username(cls, value: str) -> str:
        text = str(value).strip().lower()
        if not USERNAME_RE.match(text):
            raise ValueError(f"not a username: {value!r}")
        return text

    @field_validator("reason")
    @classmethod
    def _reason(cls, value: str) -> str:
        return " ".join(str(value).split())[:MAX_REASON_CHARS]

    @property
    def target(self) -> str:
        return self.username

    @property
    def target_kind(self) -> TargetKind:
        return TargetKind.USER


ArgsModel = BlockIPArgs | IsolateHostArgs | DisableUserArgs | RevokeSessionsArgs


# --------------------------------------------------------------------------
# Results
# --------------------------------------------------------------------------


class ToolResult(BaseModel):
    """What a tool returns, dry run or real."""

    model_config = ConfigDict(extra="forbid")

    tool: ToolName
    target: str
    target_kind: TargetKind
    #: False for a dry run. The field is named for what it asserts, so a
    #: reader of a stored result cannot mistake a simulation for an action.
    executed: bool
    #: One sentence an analyst can approve or refuse on.
    would_change: str
    reversibility: Reversibility
    #: How to put it back, when that is possible.
    reversal: str = ""
    #: Who and what this touches if it goes ahead.
    blast_radius: dict[str, Any] = Field(default_factory=dict)
    #: Only populated on a real run: what the sandbox did.
    effect: dict[str, Any] = Field(default_factory=dict)
    #: Set when the tool declined.
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def dry_run(self) -> bool:
        return not self.executed

    def summary_line(self) -> str:
        mode = "EXECUTED" if self.executed else "dry-run "
        return f"[{mode}] {self.tool.value:<16} {self.target:<24} {self.would_change}"


class ToolSpec(BaseModel):
    """A registry entry, as the planner is shown it."""

    model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)

    name: ToolName
    summary: str
    target_kind: TargetKind
    reversibility: Reversibility
    argument_schema: dict[str, Any]

    def prompt_line(self) -> str:
        return f"- {self.name.value}({self.target_kind.value}): {self.summary}"


# --------------------------------------------------------------------------
# The tools
# --------------------------------------------------------------------------


def _blast_radius_block_ip(args: BlockIPArgs, sandbox: Sandbox) -> dict[str, Any]:
    address = ipaddress.ip_address(args.ip)
    return {
        "scope": "network_edge",
        "hosts_affected": "every host behind this firewall",
        "direction": "egress and ingress",
        "internal_address": address.is_private,
        "already_blocked": args.ip in sandbox.state.blocked_ips,
        # An internal address is a different proposition: blocking one can cut
        # off a service rather than an attacker.
        "note": (
            "this is an internal address; blocking it may cut off a legitimate service"
            if address.is_private
            else "external address"
        ),
    }


def _blast_radius_isolate_host(args: IsolateHostArgs, sandbox: Sandbox) -> dict[str, Any]:
    return {
        "scope": "single_host",
        "hosts_affected": 1,
        "user_impact": "the machine loses all network access; anyone working on it stops",
        "management_access_retained": args.allow_management,
        "already_isolated": args.hostname in sandbox.state.isolated_hosts,
    }


def _blast_radius_disable_user(args: DisableUserArgs, sandbox: Sandbox) -> dict[str, Any]:
    return {
        "scope": "identity",
        "accounts_affected": 1,
        "user_impact": "the account cannot authenticate anywhere, including to recover itself",
        "service_risk": "any automation or service using this account stops",
        "already_disabled": args.username in sandbox.state.disabled_users,
    }


def _blast_radius_revoke_sessions(args: RevokeSessionsArgs, sandbox: Sandbox) -> dict[str, Any]:
    return {
        "scope": "identity",
        "accounts_affected": 1,
        "sessions_affected": Sandbox.SESSIONS_PER_USER,
        "user_impact": "the user is signed out everywhere and must authenticate again",
        "account_remains_usable": True,
    }


#: tool -> (args model, one-line summary, reversibility, reversal, radius fn)
_REGISTRY: dict[ToolName, tuple[type[BaseModel], str, Reversibility, str, Callable[..., dict]]] = {
    ToolName.BLOCK_IP: (
        BlockIPArgs,
        "Drop traffic to and from an IP address at the network edge.",
        Reversibility.REVERSIBLE,
        "Remove the firewall rule; traffic resumes immediately.",
        _blast_radius_block_ip,
    ),
    ToolName.ISOLATE_HOST: (
        IsolateHostArgs,
        "Cut a host off the network, optionally keeping the management channel.",
        Reversibility.REVERSIBLE_WITH_DISRUPTION,
        "Lift isolation; the host rejoins, but anything it was mid-way through is lost.",
        _blast_radius_isolate_host,
    ),
    ToolName.DISABLE_USER: (
        DisableUserArgs,
        "Disable an account so it cannot authenticate.",
        Reversibility.REVERSIBLE_WITH_DISRUPTION,
        "Re-enable the account; the user must sign in again and anything it was running failed.",
        _blast_radius_disable_user,
    ),
    ToolName.REVOKE_SESSIONS: (
        RevokeSessionsArgs,
        "Invalidate an account's active sessions and refresh tokens.",
        # A revoked session is gone. The user can make a new one, which is not
        # the same thing as the old one coming back.
        Reversibility.IRREVERSIBLE,
        "Cannot be undone; the user signs in again, creating new sessions.",
        _blast_radius_revoke_sessions,
    ),
}


def tool_names() -> list[str]:
    return [t.value for t in ToolName]


def parse_arguments(tool: ToolName | str, arguments: Mapping[str, Any]) -> BaseModel:
    """Validate a tool's arguments. Raises ``ToolArgumentError``.

    The single funnel every caller uses - the planner validator, the MCP
    server and the executor - so an argument cannot be validated one way in
    one path and another way in another.
    """
    try:
        name = ToolName(str(tool))
    except ValueError as exc:
        raise ToolArgumentError(
            f"no such tool: {tool!r}. Available: {', '.join(tool_names())}"
        ) from exc
    model = _REGISTRY[name][0]
    try:
        return model.model_validate(dict(arguments))
    except Exception as exc:  # noqa: BLE001 - every validation failure is one error
        raise ToolArgumentError(f"{name.value}: {_first_message(exc)}") from exc


def _first_message(exc: Exception) -> str:
    errors = getattr(exc, "errors", None)
    if callable(errors):
        try:
            first = errors()[0]
            location = ".".join(str(p) for p in first.get("loc", ())) or "argument"
            return f"{location}: {first.get('msg', 'invalid')}"
        except Exception:  # pragma: no cover - defensive
            pass
    return str(exc)


def describe(tool: ToolName | str) -> ToolSpec:
    name = ToolName(str(tool))
    model, summary, reversibility, _reversal, _radius = _REGISTRY[name]
    return ToolSpec(
        name=name,
        summary=summary,
        target_kind=_target_kind_for(name),
        reversibility=reversibility,
        argument_schema=model.model_json_schema(),
    )


def _target_kind_for(name: ToolName) -> TargetKind:
    return {
        ToolName.BLOCK_IP: TargetKind.IP,
        ToolName.ISOLATE_HOST: TargetKind.HOST,
        ToolName.DISABLE_USER: TargetKind.USER,
        ToolName.REVOKE_SESSIONS: TargetKind.USER,
    }[name]


def registry() -> list[ToolSpec]:
    """Every tool, as shown to the planner and the MCP client."""
    return [describe(name) for name in ToolName]


def run(
    tool: ToolName | str,
    arguments: Mapping[str, Any],
    *,
    token: CapabilityToken | None = None,
    issuer: CapabilityIssuer | None = None,
    plan_hash: str = "",
    action_index: int = 0,
    sandbox: Sandbox | None = None,
) -> ToolResult:
    """Run a containment tool. **Dry run unless a valid token is supplied.**

    There is no ``execute=True``. The only route to the execute branch is a
    token that verifies against ``issuer``, and only the executor holds an
    issuer with the signing secret.

    Never raises for a bad argument or a refused capability: it returns a
    ``ToolResult`` carrying the error. A containment tool that throws is a
    containment tool that can abort a response half-way through.
    """
    box = sandbox if sandbox is not None else get_sandbox()

    try:
        name = ToolName(str(tool))
    except ValueError:
        return ToolResult(
            tool=ToolName.BLOCK_IP,  # placeholder; error is what matters
            target=str(arguments.get("ip") or arguments.get("hostname") or "?")[:64],
            target_kind=TargetKind.IP,
            executed=False,
            would_change="nothing: no such tool",
            reversibility=Reversibility.REVERSIBLE,
            error=f"no such tool: {tool!r}. Available: {', '.join(tool_names())}",
        )

    _model, _summary, reversibility, reversal, radius_fn = _REGISTRY[name]
    kind = _target_kind_for(name)

    try:
        args = parse_arguments(name, arguments)
    except ToolArgumentError as exc:
        return ToolResult(
            tool=name,
            target=str(next(iter(arguments.values()), "?"))[:64],
            target_kind=kind,
            executed=False,
            would_change="nothing: the arguments were rejected",
            reversibility=reversibility,
            error=str(exc),
        )

    target = args.target  # type: ignore[union-attr]
    radius = radius_fn(args, box)
    would = _describe_change(name, args)

    # Dry run: the default, and everything below this point is the only
    # difference between a description and an action.
    if token is None or issuer is None:
        return ToolResult(
            tool=name,
            target=target,
            target_kind=kind,
            executed=False,
            would_change=would,
            reversibility=reversibility,
            reversal=reversal,
            blast_radius=radius,
        )

    try:
        issuer.verify(
            token,
            plan_hash=plan_hash,
            action_index=action_index,
            tool=name.value,
            arguments=_canonical_arguments(args),
        )
    except CapabilityError as exc:
        return ToolResult(
            tool=name,
            target=target,
            target_kind=kind,
            executed=False,
            would_change=would,
            reversibility=reversibility,
            reversal=reversal,
            blast_radius=radius,
            error=f"capability refused: {exc}",
        )

    effect = getattr(box, name.value)(
        target,
        plan_hash=token.plan_hash,
        approval_id=token.approval_id,
    )
    return ToolResult(
        tool=name,
        target=target,
        target_kind=kind,
        executed=True,
        would_change=would,
        reversibility=reversibility,
        reversal=reversal,
        blast_radius=radius,
        effect=effect,
    )


def _canonical_arguments(args: BaseModel) -> dict[str, Any]:
    """The argument form a token's digest is computed over.

    Taken from the *validated* model, not the caller's dict, so two spellings
    of the same action - ``"185.220.101.047"`` and ``"185.220.101.47"`` -
    produce the same digest and an approval for one is an approval for the
    other. Defaults the caller omitted are filled in here, which is why a
    minter must use ``canonical_arguments`` rather than its own dict.
    """
    return args.model_dump(mode="json")


def canonical_arguments(tool: ToolName | str, arguments: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical form of one action's arguments. Raises ToolArgumentError.

    The single definition of "the same action", used by whoever mints a
    capability token and by ``run`` when it verifies one. They computed it two
    different ways once, and every execution was refused as a forged token;
    the fix is that there is now only one way to compute it.
    """
    return _canonical_arguments(parse_arguments(tool, arguments))


def _describe_change(name: ToolName, args: Any) -> str:
    if name is ToolName.BLOCK_IP:
        return (
            f"Firewall would drop all traffic to and from {args.ip} "
            f"for {args.duration_minutes} minutes."
        )
    if name is ToolName.ISOLATE_HOST:
        channel = "management channel kept open" if args.allow_management else "fully cut off"
        return f"{args.hostname} would lose network access ({channel})."
    if name is ToolName.DISABLE_USER:
        return f"Account {args.username} would be disabled and unable to authenticate."
    return f"All active sessions and refresh tokens for {args.username} would be invalidated."
