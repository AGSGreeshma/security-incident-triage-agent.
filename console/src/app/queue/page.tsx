"use client";

import Link from "next/link";
import { useCallback, useEffect, useMemo, useState } from "react";

import { DecisionBadge, PlanStatusBadge, SeverityBadge, WarnBadge } from "@/components/Badges";
import { Banner, Empty, Loading, Refusal } from "@/components/Notices";
import { PlainText } from "@/components/PlainText";
import { api, type ApiFailure } from "@/lib/api";
import { clockTime, percent, relative, shortHash } from "@/lib/format";
import type { Decision, IncidentRow, Severity } from "@/lib/types";

const POLL_MS = 10_000;

const DECISIONS: { value: Decision | "untriaged" | "all"; label: string }[] = [
  { value: "all", label: "all" },
  { value: "needs_action", label: "needs action" },
  { value: "needs_human", label: "needs human" },
  { value: "auto_close", label: "auto closed" },
  { value: "untriaged", label: "not triaged" },
];

const SEVERITIES: (Severity | "all")[] = ["all", "critical", "high", "medium", "low", "info"];

export default function QueuePage() {
  const [rows, setRows] = useState<IncidentRow[] | null>(null);
  const [failure, setFailure] = useState<ApiFailure | null>(null);
  const [fetchedAt, setFetchedAt] = useState<number | null>(null);
  const [decision, setDecision] = useState<Decision | "untriaged" | "all">("all");
  const [severity, setSeverity] = useState<Severity | "all">("all");

  const load = useCallback(async () => {
    const result = await api.incidents(100);
    if (!result.ok) {
      setFailure(result);
      return;
    }
    setFailure(null);
    setRows((result.data.incidents ?? []) as IncidentRow[]);
    setFetchedAt(Date.now());
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), POLL_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const filtered = useMemo(() => {
    if (!rows) return [];
    return rows.filter((row) => {
      if (decision === "untriaged" && row.decision !== null) return false;
      if (decision !== "all" && decision !== "untriaged" && row.decision !== decision) {
        return false;
      }
      if (severity !== "all" && row.severity !== severity) return false;
      return true;
    });
  }, [rows, decision, severity]);

  const waiting = rows?.filter((row) => row.decision === "needs_action").length ?? 0;

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-ink-100">Incident queue</h1>
          <p className="text-sm text-ink-400">
            Worst first, then most recent. {waiting} awaiting a containment decision.
          </p>
        </div>
        <p className="text-xs text-ink-500" aria-live="polite">
          {fetchedAt ? `updated ${relative(new Date(fetchedAt).toISOString())}` : "loading"} ·
          refreshes every {POLL_MS / 1000}s
        </p>
      </header>

      {failure ? <Refusal failure={failure} /> : null}

      <div className="flex flex-wrap items-center gap-6 rounded-md border border-ink-800 bg-ink-900 px-4 py-3">
        <fieldset className="flex flex-wrap items-center gap-2">
          <legend className="label mr-2 inline">decision</legend>
          {DECISIONS.map((option) => (
            <button
              key={option.value}
              type="button"
              aria-pressed={decision === option.value}
              onClick={() => setDecision(option.value)}
              className={`rounded border px-2 py-1 text-xs ${
                decision === option.value
                  ? "border-signal-info/50 bg-signal-info/10 text-signal-info"
                  : "border-ink-700 text-ink-400 hover:text-ink-200"
              }`}
            >
              {option.label}
            </button>
          ))}
        </fieldset>
        <fieldset className="flex flex-wrap items-center gap-2">
          <legend className="label mr-2 inline">severity</legend>
          {SEVERITIES.map((option) => (
            <button
              key={option}
              type="button"
              aria-pressed={severity === option}
              onClick={() => setSeverity(option)}
              className={`rounded border px-2 py-1 text-xs ${
                severity === option
                  ? "border-signal-info/50 bg-signal-info/10 text-signal-info"
                  : "border-ink-700 text-ink-400 hover:text-ink-200"
              }`}
            >
              {option}
            </button>
          ))}
        </fieldset>
      </div>

      {rows === null && !failure ? <Loading what="the queue" /> : null}

      {rows !== null && filtered.length === 0 ? (
        <Empty>
          {rows.length === 0
            ? "No incidents have been correlated yet. Replay the dataset to populate the queue."
            : "No incident matches these filters."}
        </Empty>
      ) : null}

      {filtered.length > 0 ? (
        <div className="panel overflow-hidden">
          <table className="w-full border-collapse">
            <caption className="sr-only">
              Incidents, worst severity first, then most recently seen
            </caption>
            <thead>
              <tr className="border-b border-ink-700 bg-ink-850 text-left">
                <th className="cell label">incident</th>
                <th className="cell label">severity</th>
                <th className="cell label">confidence</th>
                <th className="cell label">decision</th>
                <th className="cell label">alerts</th>
                <th className="cell label">enrichment</th>
                <th className="cell label">plan</th>
                <th className="cell label">last seen</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((row) => (
                <tr
                  key={row.id}
                  className="border-b border-ink-800 last:border-0 hover:bg-ink-850/60"
                  data-testid="queue-row"
                >
                  <td className="cell">
                    <Link
                      href={`/incidents/${encodeURIComponent(row.id)}`}
                      className="font-mono text-sm text-signal-info hover:underline"
                    >
                      <PlainText value={row.id} />
                    </Link>
                  </td>
                  <td className="cell">
                    <SeverityBadge severity={row.severity} />
                  </td>
                  <td className="cell font-mono text-sm text-ink-200">
                    {percent(row.confidence)}
                  </td>
                  <td className="cell">
                    <DecisionBadge decision={row.decision} />
                  </td>
                  <td className="cell font-mono text-sm text-ink-200">{row.alerts}</td>
                  <td className="cell">
                    {row.enrichment_complete === false ? (
                      <WarnBadge
                        title={
                          row.failed_sources?.length
                            ? `sources that failed: ${row.failed_sources.join(", ")}`
                            : undefined
                        }
                      >
                        enrichment incomplete
                      </WarnBadge>
                    ) : row.enrichment_complete === true ? (
                      <span className="text-xs text-ink-500">complete</span>
                    ) : (
                      <span className="text-xs text-ink-500">-</span>
                    )}
                  </td>
                  <td className="cell">
                    <div className="flex flex-wrap items-center gap-2">
                      <PlanStatusBadge status={row.plan_status} />
                      {row.needs_senior_approval ? (
                        <WarnBadge title="a protected asset is in scope">senior</WarnBadge>
                      ) : null}
                    </div>
                    {row.plan_hash ? (
                      <p className="hash mt-1">{shortHash(row.plan_hash, 12)}</p>
                    ) : null}
                  </td>
                  <td className="cell text-xs text-ink-400">
                    {clockTime(row.last_seen)}
                    <span className="block text-ink-500">{relative(row.last_seen)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      {rows !== null && rows.some((row) => row.decision === "needs_human") ? (
        <Banner tone="warn" heading="some incidents need a human">
          The system declined to judge these: either the gateway failed or the model could
          not produce a verdict with valid citations. They have no containment plan by
          design.
        </Banner>
      ) : null}
    </div>
  );
}
