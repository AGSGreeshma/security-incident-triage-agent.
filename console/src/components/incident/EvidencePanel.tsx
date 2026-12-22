"use client";

import { useState } from "react";

import { Banner, Empty } from "@/components/Notices";
import { PlainRecord, PlainText, PlainTextBlock } from "@/components/PlainText";
import { AlertCard } from "@/components/incident/Timeline";
import { percent } from "@/lib/format";
import type { EvidenceBundle, EvidenceRow } from "@/lib/types";

/**
 * The evidence behind the verdict.
 *
 * Every citation is clickable and resolves to the thing it cites: an alert,
 * or the enrichment record the intel service cached under that exact handle.
 * A citation that cannot be resolved is shown as unresolved with the reason,
 * never hidden - the verdict did cite it, and an evidence panel that quietly
 * disagrees with the verdict is worse than one that admits a gap.
 */
export function EvidencePanel({ bundle }: { bundle: EvidenceBundle | null }) {
  const [open, setOpen] = useState<string | null>(null);

  if (!bundle) {
    return <p className="p-4 text-sm text-ink-500">no evidence has been loaded</p>;
  }
  if (bundle.evidence.length === 0) {
    return (
      <div className="p-4">
        <Empty>
          This verdict cites nothing. Triage rejects a result with no valid citation, so
          an empty panel here means the incident was escalated rather than judged.
        </Empty>
      </div>
    );
  }

  return (
    <div className="space-y-3 p-4">
      <div className="flex flex-wrap items-center gap-4 text-xs text-ink-400">
        <span>
          {bundle.count} citation{bundle.count === 1 ? "" : "s"}
        </span>
        {bundle.unresolved > 0 ? (
          <span className="text-signal-medium">{bundle.unresolved} unresolved</span>
        ) : null}
        <span>
          confidence {percent(bundle.confidence)} (model {percent(bundle.model_confidence)}
          {bundle.confidence_penalty > 0
            ? `, penalty -${Math.round(bundle.confidence_penalty * 100)} points`
            : ", no penalty"}
          )
        </span>
      </div>

      {bundle.confidence_penalty > 0 ? (
        <Banner tone="warn" heading="confidence was reduced">
          The model reported {percent(bundle.model_confidence)}. The system applied a
          penalty of {Math.round(bundle.confidence_penalty * 100)} points
          {bundle.failed_sources.length > 0
            ? ` because enrichment was incomplete (${bundle.failed_sources.join(", ")} failed)`
            : ""}
          , so the recorded confidence is {percent(bundle.confidence)}.
        </Banner>
      ) : null}

      <ul className="divide-y divide-ink-800 rounded border border-ink-700">
        {bundle.evidence.map((row, index) => {
          const key = `${row.kind}:${row.ref}:${index}`;
          return (
            <li key={key} data-testid="evidence-row">
              <button
                type="button"
                className="flex w-full flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-2 text-left hover:bg-ink-850/60"
                aria-expanded={open === key}
                onClick={() => setOpen(open === key ? null : key)}
              >
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[11px] ${
                    row.kind === "alert"
                      ? "border-ink-600 text-ink-300"
                      : "border-signal-info/40 text-signal-info"
                  }`}
                >
                  {row.kind}
                </span>
                <span className="font-mono text-xs text-signal-info">
                  <PlainText value={row.ref} />
                </span>
                {!row.resolved ? (
                  <span className="rounded border border-signal-medium/50 px-1.5 py-0.5 text-[11px] text-signal-medium">
                    unresolved
                  </span>
                ) : null}
                <span className="basis-full text-sm text-ink-300">
                  <PlainText value={row.note} fallback="(the model gave no note)" />
                </span>
              </button>
              {open === key ? (
                <div className="border-t border-ink-800 bg-ink-950/60 px-3 py-3">
                  <ResolvedCitation row={row} />
                </div>
              ) : null}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function ResolvedCitation({ row }: { row: EvidenceRow }) {
  if (!row.resolved) {
    return (
      <Banner tone="warn" heading="this citation could not be resolved">
        <PlainTextBlock value={row.unresolved_reason} />
        {row.handle ? (
          <p className="hash mt-2">
            source {row.handle.source} · {row.handle.target_type} {row.handle.target} ·
            digest {row.handle.digest}
          </p>
        ) : null}
      </Banner>
    );
  }
  if (row.kind === "alert") {
    // The citation already carries the alert; no second request for it.
    return <AlertCard alertId={row.ref} preloaded={row.alert} />;
  }
  return (
    <div className="space-y-2" data-testid="enrichment-card">
      <p className="label">enrichment record</p>
      <PlainRecord record={row.enrichment} />
      <p className="text-xs text-ink-500">
        Intel responses are untrusted data. Only typed fields are stored, and they are
        shown here as plain text.
      </p>
    </div>
  );
}
