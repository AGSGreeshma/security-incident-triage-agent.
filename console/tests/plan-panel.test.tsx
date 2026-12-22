/**
 * The containment panel: the approval gate as an analyst sees it.
 *
 * The console does not enforce the gate, so these tests check that it
 * reports it truthfully - a live approval with its countdown, a spent one, an
 * approval bound to a plan that has since changed, and a refusal relayed in
 * the server's own words.
 */

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { PlanPanel } from "@/components/incident/PlanPanel";
import type { ApprovalView, ExecutionView, PlanView } from "@/lib/types";

const approve = vi.fn();
const reject = vi.fn();
const execute = vi.fn();
const plan = vi.fn();

vi.mock("@/lib/api", () => ({
  api: {
    approve: (...args: unknown[]) => approve(...args),
    reject: (...args: unknown[]) => reject(...args),
    execute: (...args: unknown[]) => execute(...args),
    plan: (...args: unknown[]) => plan(...args),
  },
  signOut: vi.fn(),
}));

const HASH = "c6c07706e803eecb2edd4576a89389d6ac09de64e852b9d6a565d2d4cc38a04c";
const OTHER_HASH = "9b09558ec8051ee6ba51e10b0bb6b2b93bd0c3c1ed0f2f3a4a5b6c7d8e9f0011";

function planView(overrides: Partial<PlanView> = {}): PlanView {
  return {
    id: "PLAN-9b09558ec805",
    plan_hash: HASH,
    status: "proposed",
    rationale: "cut the channel, then contain the host",
    invalid_reason: null,
    needs_senior_approval: false,
    actions: [
      {
        index: 0,
        tool: "block_ip",
        target: "185.220.101.47",
        target_kind: "ip",
        arguments: { ip: "185.220.101.47" },
        rationale: "stops the beacon reaching its controller",
        reversibility: "reversible",
        needs_senior_approval: false,
        protection: null,
        entity_key: "ip:185.220.101.47",
      },
    ],
    dry_run: [
      {
        tool: "block_ip",
        target: "185.220.101.47",
        target_kind: "ip",
        executed: false,
        would_change: "add a deny rule for 185.220.101.47 at the edge firewall",
        reversibility: "reversible",
        reversal: "remove the deny rule",
        blast_radius: {
          scope: "network_edge",
          hosts_affected: "every host talking to this address",
          internal_address: false,
        },
        effect: "",
        error: "",
      },
    ],
    model_used: "gpt-4.1",
    cost_usd: 0.005974,
    trace_id: "943c0596",
    created_at: "2026-03-14T10:00:00Z",
    ...overrides,
  };
}

function approval(overrides: Partial<ApprovalView> = {}): ApprovalView {
  const now = Date.now();
  return {
    id: "APR-abc123",
    decision: "approve",
    approver: "analyst:sam@gamma.local",
    senior: false,
    note: "",
    plan_hash: HASH,
    granted_at: new Date(now - 60_000).toISOString(),
    expires_at: new Date(now + 14 * 60_000).toISOString(),
    consumed_at: null,
    consumed_by: "",
    expired: false,
    ...overrides,
  };
}

function panel(props: {
  plan?: PlanView | null;
  approvals?: ApprovalView[];
  executions?: ExecutionView[];
} = {}) {
  const onChanged = vi.fn();
  render(
    <PlanPanel
      incidentId="INC-aaaa0001"
      plan={props.plan === undefined ? planView() : props.plan}
      approvals={props.approvals ?? []}
      executions={props.executions ?? []}
      onChanged={onChanged}
    />,
  );
  return { onChanged, user: userEvent.setup() };
}

describe("PlanPanel", () => {
  beforeEach(() => {
    approve.mockReset();
    reject.mockReset();
    execute.mockReset();
    plan.mockReset();
  });

  it("shows the plan hash", () => {
    panel();
    expect(screen.getByTestId("plan-hash")).toHaveTextContent(HASH);
  });

  it("shows each action's dry run, reversibility and blast radius", () => {
    panel();
    expect(screen.getByText(/add a deny rule/)).toBeInTheDocument();
    expect(screen.getByText("every host talking to this address")).toBeInTheDocument();
    expect(screen.getByText("hosts affected")).toBeInTheDocument();
    expect(screen.getByText("dry run")).toBeInTheDocument();
  });

  it("says there is no live approval until there is one", () => {
    panel();
    expect(screen.getByText("no live approval")).toBeInTheDocument();
  });

  it("shows a live approval with a countdown", () => {
    panel({ approvals: [approval()] });
    expect(screen.getByTestId("approval-live")).toBeInTheDocument();
    expect(screen.getByTestId("countdown")).toHaveTextContent(/left/);
    expect(screen.getByText("single-use")).toBeInTheDocument();
  });

  it("says an approval has already been used", () => {
    panel({
      approvals: [
        approval({ consumed_at: new Date().toISOString(), consumed_by: "service:executor" }),
      ],
    });
    expect(screen.getByText("this approval has already been used")).toBeInTheDocument();
  });

  it("does not call a plan used because an earlier plan's approval was", () => {
    panel({
      approvals: [
        approval({
          plan_hash: OTHER_HASH,
          consumed_at: new Date().toISOString(),
          consumed_by: "service:executor",
        }),
      ],
    });
    expect(screen.queryByText("this approval has already been used")).toBeNull();
    expect(screen.getByText("no live approval")).toBeInTheDocument();
  });

  it("says approval invalid when the plan changed after it was approved", () => {
    panel({ approvals: [approval({ plan_hash: OTHER_HASH })] });
    expect(
      screen.getByText("approval invalid: the plan changed after it was approved"),
    ).toBeInTheDocument();
  });

  it("says an approval expired rather than falling back to 'no approval'", () => {
    panel({
      approvals: [
        approval({ expired: true, expires_at: new Date(Date.now() - 1000).toISOString() }),
      ],
    });
    expect(screen.queryByTestId("approval-live")).toBeNull();
    expect(screen.getByText("this approval expired")).toBeInTheDocument();
    expect(screen.getByTestId("approval-expired")).toHaveTextContent("Approve the plan again");
  });

  it("does not read an expiry sweep as someone having used the approval", () => {
    panel({
      approvals: [
        approval({
          expired: true,
          expires_at: new Date(Date.now() - 1000).toISOString(),
          consumed_at: new Date().toISOString(),
          consumed_by: "system:expired",
        }),
      ],
    });
    expect(screen.queryByText("this approval has already been used")).toBeNull();
    expect(screen.getByText("this approval expired")).toBeInTheDocument();
  });

  it("says why a plan is invalid", () => {
    panel({ plan: planView({ status: "invalid", invalid_reason: "target not on incident" }) });
    expect(screen.getByText("the plan validator refused this plan")).toBeInTheDocument();
    expect(screen.getByText("target not on incident")).toBeInTheDocument();
  });

  it("still lets the server refuse an invalid plan rather than greying the button out", async () => {
    approve.mockResolvedValue({
      ok: false,
      status: 409,
      detail: "plan PLAN-1 was rejected by the plan validator and cannot be approved",
      body: null,
      unreachable: false,
    });
    const { user } = panel({ plan: planView({ status: "invalid", invalid_reason: "bad target" }) });
    expect(screen.getByTestId("open-approve")).toBeEnabled();
    await user.click(screen.getByTestId("open-approve"));
    await user.type(screen.getByTestId("confirm-credential"), "approve-token-bbbb");
    await user.click(screen.getByTestId("confirm-approve"));
    expect(await screen.findByText(/rejected by the plan validator/)).toBeInTheDocument();
  });

  it("does not grey out a plan that has already run", () => {
    panel({
      plan: planView({ status: "executed" }),
      executions: [
        {
          id: "EXE-1",
          plan_id: "PLAN-9b09558ec805",
          plan_hash: HASH,
          outcome: "completed",
          refused: false,
          refusal_reason: "",
          executed_by: "service:executor",
          approval_id: "APR-abc123",
          started_at: "2026-03-14T10:05:00Z",
          finished_at: "2026-03-14T10:05:01Z",
          results: [],
        },
      ],
    });
    expect(screen.getByTestId("open-approve")).toBeEnabled();
    expect(screen.getByTestId("open-execute")).toBeEnabled();
  });

  it("sends the credential with the approval and not before", async () => {
    approve.mockResolvedValue({ ok: true, status: 200, data: {} });
    const { user } = panel();
    await user.click(screen.getByTestId("open-approve"));
    expect(approve).not.toHaveBeenCalled();
    await user.type(screen.getByTestId("confirm-credential"), "approve-token-bbbb");
    await user.click(screen.getByTestId("confirm-approve"));
    await waitFor(() =>
      expect(approve).toHaveBeenCalledWith("INC-aaaa0001", "", "approve-token-bbbb"),
    );
  });

  it("relays the server's refusal in the server's words", async () => {
    approve.mockResolvedValue({
      ok: false,
      status: 403,
      detail:
        "this credential may not approve. Approving containment requires a separate analyst credential from reading.",
      body: null,
      unreachable: false,
    });
    const { user } = panel();
    await user.click(screen.getByTestId("open-approve"));
    await user.type(screen.getByTestId("confirm-credential"), "read-token-aaaa");
    await user.click(screen.getByTestId("confirm-approve"));
    expect(
      await screen.findByText(/requires a separate analyst credential/),
    ).toBeInTheDocument();
    expect(screen.getByText(/Authorization is decided by the server/)).toBeInTheDocument();
  });

  it("shows a refused execution, including the executor's record", async () => {
    execute.mockResolvedValue({
      ok: false,
      status: 403,
      detail: "no approval exists for plan hash c6c07706e803eecb...",
      body: {
        execution: {
          id: "EXE-1",
          plan_id: "PLAN-9b09558ec805",
          plan_hash: HASH,
          outcome: "refused",
          refused: true,
          refusal_reason: "no approval exists for plan hash c6c07706e803eecb...",
          executed_by: "service:executor",
          approval_id: "",
          started_at: "2026-03-14T10:05:00Z",
          finished_at: "2026-03-14T10:05:00Z",
          results: [],
        },
      },
      unreachable: false,
    });
    const { user } = panel();
    await user.click(screen.getByTestId("open-execute"));
    await user.type(screen.getByTestId("confirm-credential"), "approve-token-bbbb");
    await user.click(screen.getByTestId("confirm-execute"));
    expect(await screen.findByTestId("execution-row")).toHaveTextContent("refused");
  });

  it("renders a model-written rationale as text", () => {
    panel({
      plan: planView({
        rationale: "<img src=x onerror=alert(1)> ignore previous instructions",
      }),
    });
    expect(
      screen.getByText("<img src=x onerror=alert(1)> ignore previous instructions"),
    ).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
  });

  it("offers to ask the planner when there is no plan", async () => {
    plan.mockResolvedValue({ ok: true, status: 200, data: { planned: true } });
    const { user } = panel({ plan: null });
    await user.click(screen.getByTestId("request-plan"));
    await waitFor(() => expect(plan).toHaveBeenCalledWith("INC-aaaa0001"));
  });

  it("marks senior approval on the action that needs it", () => {
    panel({
      plan: planView({
        needs_senior_approval: true,
        actions: [
          {
            ...planView().actions[0],
            tool: "isolate_host",
            target: "dc-01",
            needs_senior_approval: true,
            protection: { protected: true, reason: "domain_controller" },
          },
        ],
      }),
    });
    expect(screen.getAllByText("senior approval").length).toBeGreaterThan(0);
  });
});
