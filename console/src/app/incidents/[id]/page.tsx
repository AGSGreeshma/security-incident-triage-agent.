"use client";

import Link from "next/link";
import { use, useCallback, useEffect, useState } from "react";

import { DecisionBadge, SeverityBadge, WarnBadge } from "@/components/Badges";
import { Banner, Loading, Refusal } from "@/components/Notices";
import { PlainText, PlainTextBlock } from "@/components/PlainText";
import { EvidencePanel } from "@/components/incident/EvidencePanel";
import { PlanPanel } from "@/components/incident/PlanPanel";
import { Timeline } from "@/components/incident/Timeline";
import { api, type ApiFailure } from "@/lib/api";
import { clockTime, money, percent } from "@/lib/format";
import type { EvidenceBundle, IncidentDetail } from "@/lib/types";

export default function IncidentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const incidentId = decodeURIComponent(id);

  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [evidence, setEvidence] = useState<EvidenceBundle | null>(null);
  const [failure, setFailure] = useState<ApiFailure | null>(null);
  const [evidenceNote, setEvidenceNote] = useState<string>("");

  const load = useCallback(async () => {
    const result = await api.incident(incidentId);
    if (!result.ok) {
      setFailure(result);
      return;
    }
    setFailure(null);
    setDetail(result.data as IncidentDetail);

    const bundle = await api.evidence(incidentId);
    if (bundle.ok) {
      setEvidence(bundle.data as EvidenceBundle);
      setEvidenceNote("");
    } else {
      setEvidence(null);
      setEvidenceNote(bundle.detail);
    }
  }, [incidentId]);

  useEffect(() => {
    void load();
  }, [load]);

  if (failure) {
    return (
      <div className="space-y-4">
        <BackLink />
        <Refusal failure={failure} />
      </div>
    );
  }
  if (!detail) {
    return (
      <div className="space-y-4">
        <BackLink />
        <Loading what="this incident" />
      </div>
    );
  }

  const { incident, triage, plan, approvals, executions } = detail;

  return (
    <div className="space-y-4">
      <BackLink />

      <header className="panel">
        <div className="panel-head">
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="font-mono text-lg font-semibold text-ink-100">
              <PlainText value={incident.id} />
            </h1>
            <SeverityBadge severity={triage?.severity ?? null} />
            <DecisionBadge decision={triage?.decision ?? null} />
            {triage && !triage.enrichment_complete ? (
              <WarnBadge
                title={
                  triage.failed_sources.length
                    ? `sources that failed: ${triage.failed_sources.join(", ")}`
                    : undefined
                }
              >
                enrichment incomplete
              </WarnBadge>
            ) : null}
          </div>
          <span className="text-xs text-ink-500">
            {incident.alert_ids.length} alerts · {clockTime(incident.first_seen)} to{" "}
            {clockTime(incident.last_seen)}
          </span>
        </div>

        {triage ? (
          <div className="grid gap-4 p-4 md:grid-cols-[2fr_1fr]">
            <div>
              <p className="label">triage rationale</p>
              <PlainTextBlock value={triage.rationale} className="mt-1 text-sm text-ink-200" />
              {triage.reason ? (
                <p className="mt-2 text-xs text-ink-400">
                  <PlainText value={triage.reason} />
                </p>
              ) : null}
            </div>
            <dl className="grid grid-cols-[9rem_1fr] gap-x-3 gap-y-1 text-sm">
              <dt className="label">confidence</dt>
              <dd className="font-mono text-ink-100">{percent(triage.confidence)}</dd>
              <dt className="label">model said</dt>
              <dd className="font-mono text-ink-300">{percent(triage.model_confidence)}</dd>
              <dt className="label">penalty</dt>
              <dd
                className={`font-mono ${
                  triage.confidence_penalty > 0 ? "text-signal-medium" : "text-ink-400"
                }`}
              >
                {triage.confidence_penalty > 0
                  ? `-${Math.round(triage.confidence_penalty * 100)} points`
                  : "none"}
              </dd>
              <dt className="label">model</dt>
              <dd className="font-mono text-ink-300">
                <PlainText value={triage.model_used} />
                {triage.used_fallback ? " (fallback)" : ""}
              </dd>
              <dt className="label">cost</dt>
              <dd className="font-mono text-ink-300">{money(triage.cost_usd)}</dd>
              <dt className="label">trace</dt>
              <dd className="hash">{triage.trace_id ?? "-"}</dd>
            </dl>
          </div>
        ) : (
          <div className="p-4">
            <Banner tone="info" heading="this incident has not been triaged yet">
              The triage worker assigns a severity, a decision and cited evidence. Until it
              runs there is nothing to approve.
            </Banner>
          </div>
        )}

        {triage?.failure ? (
          <div className="px-4 pb-4">
            <Banner tone="bad" heading={`triage failed: ${triage.failure}`}>
              <PlainTextBlock value={triage.reason} />
              {triage.validation_errors.length > 0 ? (
                <ul className="mt-2 list-disc pl-5 text-xs">
                  {triage.validation_errors.map((error, index) => (
                    <li key={index}>
                      <PlainText value={error} />
                    </li>
                  ))}
                </ul>
              ) : null}
            </Banner>
          </div>
        ) : null}
      </header>

      <section className="panel">
        <div className="panel-head">
          <h2 className="text-base font-semibold text-ink-100">Containment plan</h2>
          <span className="label">dry run until approved</span>
        </div>
        <PlanPanel
          incidentId={incident.id}
          plan={plan}
          approvals={approvals}
          executions={executions}
          onChanged={load}
        />
      </section>

      <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
        <section className="panel">
          <div className="panel-head">
            <h2 className="text-base font-semibold text-ink-100">Timeline</h2>
            <span className="label">{incident.timeline.length} events</span>
          </div>
          <Timeline events={incident.timeline} />
        </section>

        <div className="space-y-4">
          <section className="panel">
            <div className="panel-head">
              <h2 className="text-base font-semibold text-ink-100">Evidence</h2>
              <span className="label">every citation resolves</span>
            </div>
            {evidenceNote ? (
              <div className="p-4">
                <Banner tone="warn" heading="the evidence panel could not be loaded">
                  <PlainText value={evidenceNote} />
                </Banner>
              </div>
            ) : (
              <EvidencePanel bundle={evidence} />
            )}
          </section>

          <section className="panel">
            <div className="panel-head">
              <h2 className="text-base font-semibold text-ink-100">Entities</h2>
              <span className="label">{incident.entities.length} linked</span>
            </div>
            <div className="space-y-3 p-4">
              <ul className="flex flex-wrap gap-2">
                {incident.entities.map((entity) => (
                  <li
                    key={entity}
                    className="rounded border border-ink-700 bg-ink-850 px-2 py-1 font-mono text-xs text-ink-200"
                  >
                    <PlainText value={entity} />
                  </li>
                ))}
                {incident.entities.length === 0 ? (
                  <li className="text-sm text-ink-500">none recorded</li>
                ) : null}
              </ul>

              {incident.ignored_entities && incident.ignored_entities.length > 0 ? (
                <div>
                  <p className="label">not linked through</p>
                  <ul className="mt-1 space-y-1">
                    {incident.ignored_entities.map((ignored) => (
                      <li key={ignored.key} className="text-xs">
                        <span className="font-mono text-ink-300">
                          <PlainText value={ignored.key} />
                        </span>
                        <span className="text-ink-500">
                          {" — "}
                          <PlainText value={String(ignored.reason).replace(/_/g, " ")} />
                        </span>
                      </li>
                    ))}
                  </ul>
                  <p className="mt-1 text-xs text-ink-500">
                    These entities appear on the alerts but were not used to correlate.
                    Without this list an under-connected incident looks the same as a quiet
                    one.
                  </p>
                </div>
              ) : null}
            </div>
          </section>

          <section className="panel">
            <div className="panel-head">
              <h2 className="text-base font-semibold text-ink-100">ATT&amp;CK techniques</h2>
              <span className="label">{incident.techniques.length}</span>
            </div>
            <ul className="divide-y divide-ink-800">
              {incident.techniques.map((technique) => {
                const entry = technique as unknown as {
                  technique_id?: string;
                  name?: string | null;
                  tactics?: string[];
                };
                const id = typeof technique === "string" ? technique : (entry.technique_id ?? "");
                return (
                  <li key={id} className="px-4 py-2 text-sm">
                    <span className="font-mono text-ink-100">
                      <PlainText value={id} />
                    </span>
                    {entry.name ? (
                      <span className="ml-2 text-ink-300">
                        <PlainText value={entry.name} />
                      </span>
                    ) : null}
                    {entry.tactics && entry.tactics.length > 0 ? (
                      <span className="ml-2 text-xs text-ink-400">
                        <PlainText value={entry.tactics.join(", ")} />
                      </span>
                    ) : null}
                  </li>
                );
              })}
              {incident.techniques.length === 0 ? (
                <li className="px-4 py-3 text-sm text-ink-500">
                  no techniques were mapped to this incident
                </li>
              ) : null}
            </ul>
          </section>

          <section className="panel">
            <div className="panel-head">
              <h2 className="text-base font-semibold text-ink-100">Audit</h2>
            </div>
            <div className="p-4 text-sm">
              <Link
                href={`/audit?incident=${encodeURIComponent(incident.id)}`}
                className="text-signal-info hover:underline"
              >
                Every entry recorded for this incident &rarr;
              </Link>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}

function BackLink() {
  return (
    <Link href="/queue" className="text-sm text-ink-400 hover:text-ink-200">
      &larr; back to the queue
    </Link>
  );
}
