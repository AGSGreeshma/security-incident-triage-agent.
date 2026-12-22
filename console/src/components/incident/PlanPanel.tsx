"use client";

import { useMemo, useState } from "react";

import { PlanStatusBadge, WarnBadge } from "@/components/Badges";
import { ConfirmAction, type ConfirmTarget } from "@/components/ConfirmAction";
import { Countdown } from "@/components/Countdown";
import { Banner, Empty, Refusal } from "@/components/Notices";
import { PlainText, PlainTextBlock } from "@/components/PlainText";
import { api, type ApiFailure, type ApiResult } from "@/lib/api";
import { clockTime, money } from "@/lib/format";
import type { ApprovalView, ExecutionView, PlanView, ToolResult } from "@/lib/types";

/**
 * The containment plan, and the three buttons that change the world.
 *
 * None of the three is ever greyed out on the console's own judgement -
 * not for an invalid plan, not for one that has already run. Every click
 * reaches the server, and the server's answer is what the analyst reads.
 * A disabled button is a decision, and the decision is not this screen's to
 * make; it would also hide the refusal that proves the gate works.
 *
 * What this component does not do is decide whether any of them is allowed.
 * It sends the request and shows what the server said. The approval gate
 * lives in the executor and the repository; a console that pre-judged it
 * would be a second copy of the rule, and the second copy is the one that
 * drifts.
 *
 * It does show the gate's state as the server reports it: whether an approval
 * exists, when it expires, whether it has been used, and whether it still
 * matches the plan on screen.
 */
export function PlanPanel({
  incidentId,
  plan,
  approvals,
  executions,
  onChanged,
}: {
  incidentId: string;
  plan: PlanView | null;
  approvals: ApprovalView[];
  executions: ExecutionView[];
  onChanged: () => void | Promise<void>;
}) {
  const [failure, setFailure] = useState<ApiFailure | null>(null);
  const [notice, setNotice] = useState<string>("");
  const [busy, setBusy] = useState<string>("");
  const [lastExecution, setLastExecution] = useState<ExecutionView | null>(null);

  const live = useMemo(() => liveApproval(approvals, plan?.plan_hash ?? ""), [approvals, plan]);
  const stale = useMemo(() => staleApproval(approvals, plan?.plan_hash ?? ""), [approvals, plan]);
  // Scoped to this plan's hash: an approval consumed against an earlier plan
  // says nothing about this one, and reporting it as "already used" would
  // tell an analyst their fresh plan had run when it had not.
  const spent = useMemo(
    () =>
      approvals.find(
        (a) =>
          a.decision === "approve" &&
          a.plan_hash === (plan?.plan_hash ?? "") &&
          a.consumed_at !== null &&
          a.consumed_by !== EXPIRY_SWEEPER,
      ) ?? null,
    [approvals, plan],
  );
  const lapsed = useMemo(
    () => expiredApproval(approvals, plan?.plan_hash ?? ""),
    [approvals, plan],
  );

  const targets: ConfirmTarget[] = (plan?.actions ?? []).map((action) => ({
    tool: action.tool,
    target: action.target,
    reversibility: action.reversibility,
    needsSenior: action.needs_senior_approval,
  }));

  async function run(
    what: string,
    call: () => Promise<ApiResult<unknown>>,
    success: string,
  ) {
    setBusy(what);
    setFailure(null);
    setNotice("");
    const result = await call();
    setBusy("");
    if (!result.ok) {
      setFailure(result);
      // A refused execution still carries the executor's own record.
      const body = result.body as { execution?: ExecutionView } | null;
      if (body?.execution) setLastExecution(body.execution);
      await onChanged();
      return;
    }
    const data = result.data as { execution?: ExecutionView };
    if (data?.execution) setLastExecution(data.execution);
    setNotice(success);
    await onChanged();
  }

  if (!plan) {
    return (
      <div className="p-4">
        <Empty>
          <p>No containment plan exists for this incident.</p>
          <p className="mt-2 text-xs">
            Only incidents triaged as <span className="font-mono">needs_action</span> get
            one. The planning worker proposes them automatically; you can also ask for one
            now.
          </p>
          <button
            type="button"
            className="btn btn-quiet mt-3"
            disabled={busy === "plan"}
            onClick={() =>
              void run("plan", () => api.plan(incidentId), "the planner has been asked for a plan")
            }
            data-testid="request-plan"
          >
            {busy === "plan" ? "asking the planner..." : "Propose containment"}
          </button>
          {failure ? (
            <div className="mt-3 text-left">
              <Refusal failure={failure} />
            </div>
          ) : null}
        </Empty>
      </div>
    );
  }

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <PlanStatusBadge status={plan.status} />
            {plan.needs_senior_approval ? (
              <WarnBadge title="a protected asset is in scope">senior approval required</WarnBadge>
            ) : null}
            <span className="text-xs text-ink-500">
              {plan.actions.length} action{plan.actions.length === 1 ? "" : "s"} ·{" "}
              {money(plan.cost_usd)} · <PlainText value={plan.model_used} />
            </span>
          </div>
          <p className="label mt-3">plan hash</p>
          <p className="hash" data-testid="plan-hash">
            {plan.plan_hash}
          </p>
        </div>
      </div>

      {plan.rationale ? (
        <div>
          <p className="label">why this plan</p>
          <PlainTextBlock value={plan.rationale} className="mt-1 text-sm text-ink-200" />
        </div>
      ) : null}

      {plan.status === "invalid" ? (
        <Banner tone="bad" heading="the plan validator refused this plan">
          <PlainTextBlock value={plan.invalid_reason ?? ""} />
          <p className="mt-1 text-xs text-ink-400">
            It cannot be approved. An invalid plan is kept on the record rather than
            deleted.
          </p>
        </Banner>
      ) : null}

      <ActionList plan={plan} />

      <ApprovalState
        plan={plan}
        live={live}
        stale={stale}
        spent={spent}
        lapsed={lapsed}
        onExpiry={() => void onChanged()}
      />

      {notice ? <Banner tone="good" heading={notice} /> : null}
      {failure ? <Refusal failure={failure} /> : null}

      <div className="flex flex-wrap items-center gap-2 border-t border-ink-800 pt-4">
        <ConfirmAction
          label="Approve"
          verb="approve"
          title="Approve this containment plan"
          planHash={plan.plan_hash}
          targets={targets}
          needsSenior={plan.needs_senior_approval}
          busy={busy === "approve"}
          credentialLabel={
            plan.needs_senior_approval ? "senior analyst credential" : "approval credential"
          }
          onConfirm={({ credential, reason }) =>
            run(
              "approve",
              () => api.approve(incidentId, reason, credential),
              "approved. The window is open until the countdown ends, and the approval is single-use.",
            )
          }
        />
        <ConfirmAction
          label="Reject"
          verb="reject"
          title="Reject this containment plan"
          planHash={plan.plan_hash}
          targets={targets}
          tone="quiet"
          requireReason
          busy={busy === "reject"}
          credentialLabel="approval credential"
          onConfirm={({ credential, reason }) =>
            run("reject", () => api.reject(incidentId, reason, credential), "rejected.")
          }
        />
        <ConfirmAction
          label="Execute"
          verb="execute"
          title="Run this plan against the simulated estate"
          planHash={plan.plan_hash}
          targets={targets}
          tone="danger"
          busy={busy === "execute"}
          credentialLabel="approval credential"
          credentialHint="The server will refuse unless a live, unused approval is bound to this exact plan hash."
          onConfirm={({ credential }) =>
            run("execute", () => api.execute(incidentId, credential), "execution completed.")
          }
        />
        <p className="ml-auto text-xs text-ink-500">
          Execution targets a sandbox that records the action. No real network is touched.
        </p>
      </div>

      <ExecutionHistory executions={executions} latest={lastExecution} />
    </div>
  );
}

function ActionList({ plan }: { plan: PlanView }) {
  const dryRunFor = (index: number): ToolResult | undefined => plan.dry_run[index];
  return (
    <ul className="divide-y divide-ink-800 rounded border border-ink-700">
      {plan.actions.map((action) => {
        const dry = dryRunFor(action.index);
        return (
          <li key={action.index} className="space-y-2 px-3 py-3" data-testid="plan-action">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <span className="font-mono text-sm text-ink-100">
                <PlainText value={action.tool} /> <span className="text-ink-500">&rarr;</span>{" "}
                <PlainText value={action.target} />
              </span>
              <span className="rounded border border-ink-700 px-1.5 py-0.5 text-[11px] text-ink-300">
                <PlainText value={action.reversibility.replace(/_/g, " ")} />
              </span>
              {action.needs_senior_approval ? (
                <WarnBadge
                  title={
                    action.protection
                      ? String(
                          (action.protection as { explanation?: string }).explanation ??
                            "protected asset",
                        )
                      : "protected asset"
                  }
                >
                  senior approval
                </WarnBadge>
              ) : null}
            </div>
            <p className="text-sm text-ink-300">
              <PlainText value={action.rationale} />
            </p>
            {dry ? (
              <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1 rounded bg-ink-950/60 p-2 text-xs">
                <dt className="label">would change</dt>
                <dd className="text-ink-200">
                  <PlainText value={dry.would_change} />
                </dd>
                <dt className="label">blast radius</dt>
                <dd className="text-ink-200">
                  <BlastRadius value={dry.blast_radius} />
                </dd>
                <dt className="label">reversal</dt>
                <dd className="text-ink-200">
                  <PlainText value={dry.reversal} />
                </dd>
                <dt className="label">mode</dt>
                <dd className={dry.executed ? "text-signal-low" : "text-ink-300"}>
                  {dry.executed ? "executed" : "dry run"}
                </dd>
              </dl>
            ) : (
              <p className="text-xs text-ink-500">no dry run has been recorded yet</p>
            )}
          </li>
        );
      })}
      {plan.actions.length === 0 ? (
        <li className="px-3 py-3 text-sm text-ink-500">
          this plan proposes no actions
        </li>
      ) : null}
    </ul>
  );
}

/**
 * What else this action touches.
 *
 * The tools report it as named fields - scope, hosts affected, who stops
 * working - rather than a sentence, so it is shown as fields. Both the keys
 * and the values go through PlainText: nothing here is the console's own
 * text.
 */
function BlastRadius({ value }: { value: Record<string, unknown> | string | null | undefined }) {
  if (typeof value === "string") {
    return <PlainText value={value} />;
  }
  if (!value || Object.keys(value).length === 0) {
    return <span className="text-ink-500">not reported</span>;
  }
  return (
    <ul className="space-y-0.5">
      {Object.entries(value).map(([key, item]) => (
        <li key={key}>
          <span className="text-ink-400">
            <PlainText value={key.replace(/_/g, " ")} />:
          </span>{" "}
          <PlainText
            value={typeof item === "string" ? item : JSON.stringify(item)}
            className="break-words"
          />
        </li>
      ))}
    </ul>
  );
}

function ApprovalState({
  plan,
  live,
  stale,
  spent,
  lapsed,
  onExpiry,
}: {
  plan: PlanView;
  live: ApprovalView | null;
  stale: ApprovalView | null;
  spent: ApprovalView | null;
  lapsed: ApprovalView | null;
  onExpiry: () => void;
}) {
  if (stale) {
    return (
      <Banner tone="bad" heading="approval invalid: the plan changed after it was approved">
        <p>
          The approval on record is bound to{" "}
          <span className="hash">{stale.plan_hash}</span>, and the plan on screen hashes to{" "}
          <span className="hash">{plan.plan_hash}</span>. The server will refuse to run
          it. Approve the current plan to proceed.
        </p>
      </Banner>
    );
  }
  if (live) {
    return (
      <div
        className="flex flex-wrap items-center gap-3 rounded border border-signal-info/40 bg-signal-info/10 px-3 py-2 text-sm"
        data-testid="approval-live"
      >
        <span className="text-signal-info">approved</span>
        <span className="text-ink-300">
          by <PlainText value={live.approver} />
          {live.senior ? " (senior)" : ""} at {clockTime(live.granted_at)}
        </span>
        <Countdown expiresAt={live.expires_at} onExpiry={onExpiry} />
        <span className="text-xs text-ink-400">single-use</span>
      </div>
    );
  }
  if (lapsed) {
    return (
      <Banner tone="warn" heading="this approval expired">
        <p data-testid="approval-expired">
          Approved by <PlainText value={lapsed.approver} /> at{" "}
          {clockTime(lapsed.granted_at)} and good until {clockTime(lapsed.expires_at)}.
          The window has closed, so execution will be refused. Approve the plan again to
          reopen it.
        </p>
      </Banner>
    );
  }
  if (spent) {
    return (
      <Banner tone="info" heading="this approval has already been used">
        <p>
          Approvals are single-use. It was consumed
          {spent.consumed_at ? ` at ${clockTime(spent.consumed_at)}` : ""}
          {spent.consumed_by ? (
            <>
              {" by "}
              <PlainText value={spent.consumed_by} />
            </>
          ) : null}
          . Running this plan again needs a fresh approval.
        </p>
      </Banner>
    );
  }
  const rejected = plan.status === "rejected";
  return (
    <Banner tone={rejected ? "info" : "warn"} heading={
      rejected ? "this plan was rejected" : "no live approval"
    }>
      <p>
        {rejected
          ? "Nothing will run against this plan."
          : "Execution will be refused until an analyst approves this exact plan hash."}
      </p>
    </Banner>
  );
}

function ExecutionHistory({
  executions,
  latest,
}: {
  executions: ExecutionView[];
  latest: ExecutionView | null;
}) {
  const rows = latest
    ? [latest, ...executions.filter((e) => e.id !== latest.id)]
    : executions;
  if (rows.length === 0) return null;
  return (
    <div>
      <p className="label">executions</p>
      <ul className="mt-1 space-y-2">
        {rows.map((execution) => (
          <li
            key={execution.id}
            className="rounded border border-ink-700 bg-ink-950/50 p-3"
            data-testid="execution-row"
          >
            <div className="flex flex-wrap items-baseline gap-3 text-sm">
              <span
                className={
                  execution.refused
                    ? "text-signal-critical"
                    : execution.outcome === "completed"
                      ? "text-signal-low"
                      : "text-signal-medium"
                }
              >
                {execution.refused ? "refused" : execution.outcome}
              </span>
              <span className="text-xs text-ink-400">
                by <PlainText value={execution.executed_by} /> ·{" "}
                {clockTime(execution.started_at)}
              </span>
              <span className="hash ml-auto">{execution.plan_hash}</span>
            </div>
            {execution.refusal_reason ? (
              <PlainTextBlock
                value={execution.refusal_reason}
                className="mt-2 text-sm text-ink-200"
              />
            ) : null}
            {execution.results.length > 0 ? (
              <ul className="mt-2 space-y-1">
                {execution.results.map((result, index) => (
                  <li key={`${result.tool}-${index}`} className="font-mono text-xs">
                    <span className={result.executed ? "text-signal-low" : "text-ink-400"}>
                      [{result.executed ? "EXECUTED" : "dry run"}]
                    </span>{" "}
                    <PlainText value={result.tool} /> <span className="text-ink-500">&rarr;</span>{" "}
                    <PlainText value={result.target} />
                    {result.error ? (
                      <span className="text-signal-critical">
                        {" "}
                        <PlainText value={result.error} />
                      </span>
                    ) : null}
                  </li>
                ))}
              </ul>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

/**
 * How the server marks an approval it retired at expiry. It cannot be a
 * partial index predicate on the database side (`now()` is not immutable), so
 * expiry is swept into `consumed_by` instead - and the console must not read
 * that as "someone used it".
 */
export const EXPIRY_SWEEPER = "system:expired";

/** An approval for this plan whose window has closed. */
export function expiredApproval(
  approvals: ApprovalView[],
  planHash: string,
): ApprovalView | null {
  return (
    approvals.find(
      (approval) =>
        approval.decision === "approve" &&
        approval.plan_hash === planHash &&
        (approval.expired || approval.consumed_by === EXPIRY_SWEEPER) &&
        (approval.consumed_at === null || approval.consumed_by === EXPIRY_SWEEPER),
    ) ?? null
  );
}

/** An approval that could still authorise the plan on screen. */
export function liveApproval(approvals: ApprovalView[], planHash: string): ApprovalView | null {
  return (
    approvals.find(
      (approval) =>
        approval.decision === "approve" &&
        approval.plan_hash === planHash &&
        approval.consumed_at === null &&
        !approval.expired,
    ) ?? null
  );
}

/** An approval for a plan that has since changed. */
export function staleApproval(approvals: ApprovalView[], planHash: string): ApprovalView | null {
  return (
    approvals.find(
      (approval) =>
        approval.decision === "approve" &&
        approval.plan_hash !== planHash &&
        approval.consumed_at === null &&
        !approval.expired,
    ) ?? null
  );
}
