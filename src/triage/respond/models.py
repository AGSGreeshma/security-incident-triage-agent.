"""Plans, approvals and execution records.

The plan hash is the spine of this milestone. It is SHA-256 over the canonical
JSON of what the plan *would do* - the incident, and the ordered list of
(tool, arguments). Everything downstream binds to it: an approval is for one
hash, a capability token carries one hash, the executor recomputes the hash of
the plan in front of it and refuses if it has moved.

What the hash deliberately excludes: the plan's id, its timestamps, the
model's rationale, its status. Those can change without changing what would
happen to the estate, and a hash that moved when a rationale was reworded
would make the gate useless in practice - every re-read would look like
tampering.

What it deliberately includes: the *order* of actions. Isolating a host and
then disabling a user is not the same operation as the reverse, and an
approval for one is not an approval for the other.

``Approval`` is single-use and expiring by construction. ``consumed_at`` is
set when it is spent, and ``usable_at`` answers the only question the executor
asks: may this approval authorise this plan, right now?
"""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from triage.audit.chain import canonical_json, sha256_hex
from triage.respond.protected import Protection
from triage.respond.tools import Reversibility, TargetKind, ToolName, ToolResult

#: Default approval lifetime. Short on purpose: an approval is a statement
#: about the situation as the analyst just read it, and containment decisions
#: go stale fast. The brief's 15 minutes.
DEFAULT_APPROVAL_TTL_MINUTES = 15

#: A plan with more actions than this is not a containment plan, it is a
#: rampage. The dataset's worst incident needs four.
MAX_PLAN_ACTIONS = 8

MAX_RATIONALE_CHARS = 1200
MAX_NOTE_CHARS = 500

#: Identities that may never approve. Matched as a prefix on the actor string,
#: so `agent:` covers every service identity this system will ever mint.
AGENT_ACTOR_PREFIXES: tuple[str, ...] = ("agent:", "service:", "system")
ANALYST_ACTOR_PREFIX = "analyst:"

#: Written into ``consumed_by`` when an approval is retired because it ran out
#: of time rather than because it was spent.
#:
#: The single-use guarantee is a UNIQUE index on "unconsumed approvals for this
#: plan hash", and an index predicate cannot refer to ``now()``. So an expired
#: approval has to be swept into the consumed state, or it would occupy the
#: slot forever and a plan whose approval timed out could never be approved
#: again. The sentinel keeps "expired" distinguishable from "used" in the
#: refusal an analyst reads.
EXPIRY_SWEEPER = "system:expired"


class PlanStatus(StrEnum):
    """Where a plan is in its life."""

    PROPOSED = "proposed"
    #: Validation refused it: an invented tool, a target not on the incident.
    INVALID = "invalid"
    #: Shown to an analyst as a dry run; waiting on a decision.
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTED = "executed"
    FAILED = "failed"
    EXPIRED = "expired"


class ApprovalDecision(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


class PlannedAction(BaseModel):
    """One containment step. Validated before it is ever part of a plan."""

    model_config = ConfigDict(extra="forbid")

    #: Position in the plan. Part of the hash, and part of what a capability
    #: token binds to.
    index: int = Field(ge=0)
    tool: ToolName
    arguments: dict[str, Any] = Field(default_factory=dict)
    #: Derived from the validated arguments, not taken from the model.
    target: str = Field(min_length=1)
    target_kind: TargetKind
    #: The planner's reason, in its own words. Never copied from alert text.
    rationale: str = ""
    reversibility: Reversibility = Reversibility.REVERSIBLE
    #: Set by ``protected.require_senior``, in code. A planner cannot clear it.
    needs_senior_approval: bool = False
    protection: dict[str, Any] = Field(default_factory=dict)
    #: Which of the incident's entities justifies this target.
    entity_key: str = ""

    @field_validator("rationale")
    @classmethod
    def _rationale(cls, value: str) -> str:
        return " ".join(str(value).split())[:MAX_RATIONALE_CHARS]

    def hashable(self) -> dict[str, Any]:
        """Only what changes the effect on the estate."""
        return {"tool": self.tool.value, "arguments": self.arguments, "index": self.index}

    def summary_line(self) -> str:
        flag = "  [SENIOR APPROVAL REQUIRED]" if self.needs_senior_approval else ""
        return f"{self.index}. {self.tool.value}({self.target}){flag}"


class Plan(BaseModel):
    """A proposed containment, as a dry run until someone says otherwise."""

    model_config = ConfigDict(extra="forbid")

    id: str
    incident_id: str
    status: PlanStatus = PlanStatus.PROPOSED
    actions: list[PlannedAction] = Field(default_factory=list)
    #: The model's explanation of the plan as a whole.
    rationale: str = ""
    #: Set when validation refused the plan.
    invalid_reason: str = ""
    #: The dry-run results, one per action, as shown to the approver.
    dry_run: list[ToolResult] = Field(default_factory=list)

    #: Provenance, mirroring TriageResult.
    model_requested: str = ""
    model_used: str = ""
    used_fallback: bool = False
    attempts: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    trace_id: str | None = None

    #: The triage verdict this plan responds to. A plan is only meaningful
    #: against the incident as it was when triage saw it.
    triage_digest: str = ""
    created_at: datetime | None = None

    @field_validator("rationale")
    @classmethod
    def _rationale(cls, value: str) -> str:
        return " ".join(str(value).split())[:MAX_RATIONALE_CHARS]

    @field_validator("actions")
    @classmethod
    def _cap(cls, value: list[PlannedAction]) -> list[PlannedAction]:
        if len(value) > MAX_PLAN_ACTIONS:
            raise ValueError(
                f"a containment plan may hold at most {MAX_PLAN_ACTIONS} actions, "
                f"got {len(value)}"
            )
        return value

    @model_validator(mode="after")
    def _indices_are_dense(self) -> Plan:
        for position, action in enumerate(self.actions):
            if action.index != position:
                raise ValueError(
                    f"action indices must be 0..n-1 in order; action at position "
                    f"{position} claims index {action.index}"
                )
        return self

    @property
    def plan_hash(self) -> str:
        """SHA-256 over what this plan would do. The gate's identity."""
        return plan_hash_for(self.incident_id, self.actions)

    @property
    def needs_senior_approval(self) -> bool:
        return any(a.needs_senior_approval for a in self.actions)

    @property
    def is_empty(self) -> bool:
        return not self.actions

    @property
    def targets(self) -> list[str]:
        return [a.target for a in self.actions]

    @property
    def irreversible_actions(self) -> list[PlannedAction]:
        return [a for a in self.actions if a.reversibility is Reversibility.IRREVERSIBLE]

    def action(self, index: int) -> PlannedAction:
        for candidate in self.actions:
            if candidate.index == index:
                return candidate
        raise IndexError(f"plan {self.id} has no action {index}")

    def audit_payload(self) -> dict[str, Any]:
        """What goes in the audit log. Identifiers and shapes, no free text
        from anything untrusted."""
        return {
            "plan_id": self.id,
            "incident_id": self.incident_id,
            "status": self.status.value,
            "action_count": len(self.actions),
            "actions": [
                {
                    "index": a.index,
                    "tool": a.tool.value,
                    "target": a.target,
                    "target_kind": a.target_kind.value,
                    "reversibility": a.reversibility.value,
                    "needs_senior_approval": a.needs_senior_approval,
                }
                for a in self.actions
            ],
            "needs_senior_approval": self.needs_senior_approval,
            "model_used": self.model_used,
            "used_fallback": self.used_fallback,
            "triage_digest": self.triage_digest,
        }

    def render(self, *, verbose: bool = True) -> str:
        lines = [
            f"{self.id}  ({self.incident_id})",
            f"  status:    {self.status.value}",
            f"  plan hash: {self.plan_hash}",
        ]
        if self.invalid_reason:
            lines.append(f"  refused:   {self.invalid_reason}")
        if self.rationale:
            lines.append(f"  rationale: {self.rationale}")
        if self.needs_senior_approval:
            lines.append("  *** contains an action against a protected asset ***")
        if not self.actions:
            lines.append("  (no actions proposed)")
        for action in self.actions:
            lines.append(f"  {action.summary_line()}")
            if action.rationale:
                lines.append(f"       why: {action.rationale}")
            if action.needs_senior_approval and action.protection:
                lines.append(
                    f"       protected: {action.protection.get('reason')} "
                    f"({action.protection.get('explanation')})"
                )
            result = next((r for r in self.dry_run if r.target == action.target), None)
            if result is not None:
                lines.append(f"       would: {result.would_change}")
                lines.append(f"       undo:  {result.reversibility.value} - {result.reversal}")
                if verbose and result.blast_radius:
                    lines.append(f"       blast: {result.blast_radius}")
        if verbose:
            lines.append(
                f"  model: {self.model_used or self.model_requested or 'n/a'}"
                + ("  (fallback)" if self.used_fallback else "")
                + f"  attempts={self.attempts}"
                f"  tokens={self.prompt_tokens}/{self.completion_tokens}"
                f"  cost=${self.cost_usd:.6f}"
            )
            if self.trace_id:
                lines.append(f"  trace: {self.trace_id}")
        return "\n".join(lines)


def plan_hash_for(incident_id: str, actions: Sequence[PlannedAction]) -> str:
    """The canonical hash of a plan's effect.

    Covers the incident and the ordered actions, and nothing else. Two plans
    that would do the same thing to the same incident hash the same, however
    differently they were worded or whenever they were produced.
    """
    return sha256_hex(
        canonical_json(
            {
                "incident_id": incident_id,
                "actions": [a.hashable() for a in actions],
            }
        )
    )


def plan_id_for(incident_id: str, plan_hash: str) -> str:
    return f"PLAN-{sha256_hex(f'{incident_id}:{plan_hash}')[:12]}"


class ApprovalError(PermissionError):
    """An approval that must not be created or must not be honoured."""


def is_agent_actor(actor: str) -> bool:
    """Is this a service identity rather than a person?

    The rule the brief marks as never cut: the agent can never approve its own
    plan. Checked on a prefix so no future service identity has to be
    remembered and added here.
    """
    value = actor.strip().lower()
    return any(value.startswith(prefix) for prefix in AGENT_ACTOR_PREFIXES)


class Approval(BaseModel):
    """A human's decision on one exact plan.

    Bound to the plan hash, not the plan id. A plan whose actions were edited
    keeps its id and changes its hash, and that is precisely the case this
    binding exists to refuse.
    """

    model_config = ConfigDict(extra="forbid")

    id: str
    plan_hash: str = Field(min_length=64, max_length=64)
    plan_id: str
    incident_id: str
    decision: ApprovalDecision
    #: Who decided. Must be an analyst identity; the agent can never appear.
    approver: str = Field(min_length=1, max_length=200)
    #: True when the approver held a senior credential.
    senior: bool = False
    note: str = ""
    granted_at: datetime
    expires_at: datetime
    #: Set the moment it is spent. Single-use is enforced here and by a
    #: UNIQUE index in the migration.
    consumed_at: datetime | None = None
    consumed_by: str | None = None

    @field_validator("note")
    @classmethod
    def _note(cls, value: str) -> str:
        return " ".join(str(value).split())[:MAX_NOTE_CHARS]

    @field_validator("granted_at", "expires_at", "consumed_at")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)

    @model_validator(mode="after")
    def _no_self_approval(self) -> Approval:
        if is_agent_actor(self.approver):
            raise ValueError(
                f"{self.approver!r} is a service identity and may never approve a plan. "
                "Approval requires a separate analyst credential."
            )
        if not self.approver.strip().lower().startswith(ANALYST_ACTOR_PREFIX):
            raise ValueError(
                f"approver must be an analyst identity (got {self.approver!r}); "
                f"expected a value beginning {ANALYST_ACTOR_PREFIX!r}"
            )
        if self.expires_at <= self.granted_at:
            raise ValueError("an approval must expire after it was granted")
        return self

    @property
    def approved(self) -> bool:
        return self.decision is ApprovalDecision.APPROVE

    @property
    def consumed(self) -> bool:
        return self.consumed_at is not None

    def expired_at(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(tz=UTC)) >= self.expires_at

    def usable_for(
        self,
        plan_hash: str,
        *,
        now: datetime | None = None,
        needs_senior: bool = False,
    ) -> tuple[bool, str]:
        """May this approval authorise that plan, right now?

        Returns ``(usable, reason)``. The reason is written for the refusal
        the executor will record, so it says what was wrong rather than only
        that something was.
        """
        moment = now or datetime.now(tz=UTC)
        if self.decision is not ApprovalDecision.APPROVE:
            return False, f"the plan was {self.decision.value}ed by {self.approver}"
        if self.plan_hash != plan_hash:
            return False, (
                f"this approval is for plan hash {self.plan_hash[:16]}..., "
                f"the plan in front of the executor hashes to {plan_hash[:16]}... "
                "- the plan changed after it was approved"
            )
        if self.consumed and self.consumed_by == EXPIRY_SWEEPER:
            return False, (
                f"this approval expired at {self.expires_at.isoformat()} and was "
                "retired; approve the plan again"
            )
        if self.consumed:
            return False, (
                f"this approval was already used at "
                f"{self.consumed_at.isoformat() if self.consumed_at else 'unknown'} "
                "- approvals are single-use"
            )
        if self.expired_at(moment):
            age = (moment - self.expires_at).total_seconds()
            return False, (
                f"this approval expired at {self.expires_at.isoformat()} "
                f"({age:.0f}s ago)"
            )
        if needs_senior and not self.senior:
            return False, (
                "this plan acts on a protected asset and needs senior approval; "
                f"{self.approver} approved it with an ordinary analyst credential"
            )
        return True, "valid"

    def audit_payload(self) -> dict[str, Any]:
        return {
            "approval_id": self.id,
            "plan_id": self.plan_id,
            "incident_id": self.incident_id,
            "decision": self.decision.value,
            "approver": self.approver,
            "senior": self.senior,
            "granted_at": self.granted_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
        }


def new_approval(
    *,
    plan: Plan,
    approver: str,
    decision: ApprovalDecision,
    senior: bool = False,
    note: str = "",
    ttl_minutes: int = DEFAULT_APPROVAL_TTL_MINUTES,
    now: datetime | None = None,
) -> Approval:
    """Build an approval for a plan.

    Raises ``ApprovalError`` - not a ``ValidationError`` - when the approver
    may not approve. Every caller has to handle that case, and the API layer
    has to turn it into a 403, so it gets one exception type rather than a
    pydantic error to unwrap.
    """
    moment = now or datetime.now(tz=UTC)
    digest = plan.plan_hash

    # Checked here as well as in the model validator so the message survives.
    if is_agent_actor(approver):
        raise ApprovalError(
            f"{approver!r} is a service identity and may never approve a plan. "
            "Approval requires a separate analyst credential."
        )
    if not approver.strip().lower().startswith(ANALYST_ACTOR_PREFIX):
        raise ApprovalError(
            f"approver must be an analyst identity (got {approver!r}); "
            f"expected a value beginning {ANALYST_ACTOR_PREFIX!r}"
        )
    if ttl_minutes <= 0:
        raise ApprovalError("an approval must be valid for a positive length of time")

    try:
        return Approval(
            # Random, not derived. An id built from
            # (plan hash, approver, timestamp) collided: datetime.now() on
            # Windows has roughly 15ms granularity, so two approvals created
            # back to back - a rejection and then an approval, say - got the
            # same id and the second violated the primary key. The commitment
            # that has to be deterministic is plan_hash; the id is a label.
            id=f"APR-{secrets.token_hex(6)}",
            plan_hash=digest,
            plan_id=plan.id,
            incident_id=plan.incident_id,
            decision=decision,
            approver=approver,
            senior=senior,
            note=note,
            granted_at=moment,
            expires_at=moment + timedelta(minutes=ttl_minutes),
        )
    except ValidationError as exc:
        raise ApprovalError(str(exc)) from exc


class ExecutionOutcome(StrEnum):
    REFUSED = "refused"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class Execution(BaseModel):
    """What happened when a plan was run, or why it was not."""

    model_config = ConfigDict(extra="forbid")

    id: str
    plan_id: str
    plan_hash: str
    incident_id: str
    approval_id: str | None = None
    outcome: ExecutionOutcome
    #: Why the executor refused. Empty on a completed run.
    refusal_reason: str = ""
    results: list[ToolResult] = Field(default_factory=list)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    executed_by: str = ""

    @property
    def refused(self) -> bool:
        return self.outcome is ExecutionOutcome.REFUSED

    @property
    def executed_count(self) -> int:
        return sum(1 for r in self.results if r.executed)

    def audit_payload(self) -> dict[str, Any]:
        return {
            "execution_id": self.id,
            "plan_id": self.plan_id,
            "incident_id": self.incident_id,
            "approval_id": self.approval_id,
            "outcome": self.outcome.value,
            "refusal_reason": self.refusal_reason[:400],
            "actions_executed": self.executed_count,
            "actions_total": len(self.results),
            "results": [
                {
                    "tool": r.tool.value,
                    "target": r.target,
                    "executed": r.executed,
                    "error": r.error[:200] if r.error else None,
                }
                for r in self.results
            ],
        }

    def render(self) -> str:
        lines = [
            f"{self.id}  ({self.plan_id} / {self.incident_id})",
            f"  outcome:  {self.outcome.value}",
            f"  plan hash: {self.plan_hash}",
        ]
        if self.approval_id:
            lines.append(f"  approval: {self.approval_id}")
        if self.refusal_reason:
            lines.append(f"  REFUSED:  {self.refusal_reason}")
        for result in self.results:
            lines.append(f"  {result.summary_line()}")
            if result.error:
                lines.append(f"       error: {result.error}")
        return "\n".join(lines)


__all__ = [
    "EXPIRY_SWEEPER",
    "AGENT_ACTOR_PREFIXES",
    "ANALYST_ACTOR_PREFIX",
    "DEFAULT_APPROVAL_TTL_MINUTES",
    "MAX_PLAN_ACTIONS",
    "Approval",
    "ApprovalDecision",
    "ApprovalError",
    "Execution",
    "ExecutionOutcome",
    "Plan",
    "PlanStatus",
    "PlannedAction",
    "Protection",
    "is_agent_actor",
    "new_approval",
    "plan_hash_for",
    "plan_id_for",
]
