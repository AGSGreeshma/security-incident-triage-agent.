"""Containment: typed tools, a planner, approvals and a simulated executor.

The order things happen in, and where each rule lives:

    planner.propose_plan   -> a Plan of PlannedActions, every target checked
                              in code against the incident's own entities
    tools.run              -> a dry run, which is all a tool does without a
                              capability token
    models.new_approval    -> an Approval bound to one plan hash, one
                              approver, an expiry and a single use
    executor.execute_plan  -> refuses unless that approval is valid, then
                              mints the token and runs against the sandbox

Nothing here touches a real network or a real directory. ``sandbox.Sandbox``
is the only target, and it records rather than acts.
"""

from triage.respond.capability import (
    DEFAULT_TOKEN_TTL_SECONDS,
    CapabilityError,
    CapabilityIssuer,
    CapabilityToken,
    action_digest,
)
from triage.respond.models import (
    AGENT_ACTOR_PREFIXES,
    ANALYST_ACTOR_PREFIX,
    DEFAULT_APPROVAL_TTL_MINUTES,
    MAX_PLAN_ACTIONS,
    Approval,
    ApprovalDecision,
    ApprovalError,
    Execution,
    ExecutionOutcome,
    Plan,
    PlannedAction,
    PlanStatus,
    is_agent_actor,
    new_approval,
    plan_hash_for,
    plan_id_for,
)
from triage.respond.protected import (
    NOT_PROTECTED,
    ProtectedAssets,
    Protection,
    ProtectionReason,
    require_senior,
)
from triage.respond.sandbox import Sandbox, SandboxRecord, SandboxState, get_sandbox, set_sandbox
from triage.respond.tools import (
    Reversibility,
    TargetKind,
    ToolArgumentError,
    ToolName,
    ToolResult,
    ToolSpec,
    describe,
    parse_arguments,
    registry,
    run,
    tool_names,
)
from triage.respond.worker import (
    PLANNER_ACTOR,
    PlanningService,
    PlanOutcome,
    PlanSweep,
    needs_plan,
    run_worker,
)

__all__ = [
    "AGENT_ACTOR_PREFIXES",
    "ANALYST_ACTOR_PREFIX",
    "DEFAULT_APPROVAL_TTL_MINUTES",
    "DEFAULT_TOKEN_TTL_SECONDS",
    "MAX_PLAN_ACTIONS",
    "NOT_PROTECTED",
    "PLANNER_ACTOR",
    "Approval",
    "ApprovalDecision",
    "ApprovalError",
    "CapabilityError",
    "CapabilityIssuer",
    "CapabilityToken",
    "Execution",
    "ExecutionOutcome",
    "Plan",
    "PlanOutcome",
    "PlanStatus",
    "PlanSweep",
    "PlannedAction",
    "PlanningService",
    "ProtectedAssets",
    "Protection",
    "ProtectionReason",
    "Reversibility",
    "Sandbox",
    "SandboxRecord",
    "SandboxState",
    "TargetKind",
    "ToolArgumentError",
    "ToolName",
    "ToolResult",
    "ToolSpec",
    "action_digest",
    "describe",
    "get_sandbox",
    "is_agent_actor",
    "needs_plan",
    "new_approval",
    "parse_arguments",
    "plan_hash_for",
    "plan_id_for",
    "registry",
    "require_senior",
    "run",
    "run_worker",
    "set_sandbox",
    "tool_names",
]
