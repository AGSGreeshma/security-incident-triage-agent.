"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";

import { Banner, Loading, Refusal } from "@/components/Notices";
import { PlainText } from "@/components/PlainText";
import { api, type ApiFailure } from "@/lib/api";
import { clockTime, money, percent } from "@/lib/format";
import type { Metrics } from "@/lib/types";

const REFRESH_MS = 15_000;

/**
 * The dashboard.
 *
 * Every number on this page is computed by the API from stored records and
 * sent whole; the console does no arithmetic of its own beyond formatting.
 * That matters because the thing a dashboard is easiest to get wrong is
 * showing a plausible number nobody measured. Where the API could not compute
 * something it sends null or a reason, and this page prints the reason.
 *
 * Severity agreement and the false-positive rate are the exception worth
 * reading the caption for: they need labelled ground truth, so they come from
 * the last saved eval report, not from live traffic.
 */
export default function MetricsPage() {
  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [failure, setFailure] = useState<ApiFailure | null>(null);

  const load = useCallback(async () => {
    const result = await api.metrics();
    if (!result.ok) {
      setFailure(result);
      return;
    }
    setFailure(null);
    setMetrics(result.data);
  }, []);

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => clearInterval(timer);
  }, [load]);

  if (failure) {
    return (
      <main className="mx-auto w-full max-w-[1400px] px-6 py-6">
        <h1 className="mb-4 text-xl font-semibold text-ink-100">Metrics</h1>
        <Refusal failure={failure} />
      </main>
    );
  }
  if (!metrics) {
    return (
      <main className="mx-auto w-full max-w-[1400px] px-6 py-6">
        <Loading what="the counters" />
      </main>
    );
  }

  const alerts = metrics.alerts;
  const evaluation = metrics.evaluation;

  return (
    <main className="mx-auto w-full max-w-[1400px] px-6 py-6">
      <div className="mb-5 flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-ink-100">Metrics</h1>
          <p className="mt-1 text-sm text-ink-400">
            Computed from stored alerts, triage results and the audit chain.
            Refreshed every {REFRESH_MS / 1000} seconds.
          </p>
        </div>
        <p className="text-xs text-ink-500" data-testid="generated-at">
          as of {clockTime(metrics.generated_at)}
        </p>
      </div>

      <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <Stat
          testId="stat-alerts-per-hour"
          label="alerts / hour"
          value={
            alerts.unavailable ? "-" : fixed(alerts.mean_per_hour, 1)
          }
          caption={
            alerts.unavailable
              ? alerts.unavailable
              : `${alerts.total ?? 0} alerts over ${alerts.span_hours ?? 0}h, ` +
                `peak ${alerts.peak_per_hour ?? 0}`
          }
        />
        <Stat
          testId="stat-auto-closed"
          label="auto-closed"
          value={percent(metrics.decisions.auto_closed_share)}
          caption={`${metrics.decisions.auto_closed} of ${metrics.decisions.triaged} triaged`}
        />
        <Stat
          testId="stat-p95"
          label="p95 triage latency"
          value={metrics.latency.p95_ms === null ? "-" : `${seconds(metrics.latency.p95_ms)}s`}
          caption={
            metrics.latency.samples === 0
              ? "no latency recorded yet"
              : `enrich + model · p50 ${seconds(metrics.latency.p50_ms)}s · ${metrics.latency.samples} samples`
          }
        />
        <Stat
          testId="stat-cost"
          label="cost / incident"
          value={money(metrics.cost.per_incident_usd)}
          caption={`${money(metrics.cost.total_usd)} over ${metrics.cost.tokens} tokens`}
        />
        <Stat
          testId="stat-agreement"
          label="severity agreement"
          value={evaluation ? percent(evaluation.severity_agreement) : "-"}
          caption={
            evaluation
              ? `${evaluation.mode} eval, ${evaluation.incidents_scored} scored`
              : "no eval saved"
          }
        />
        <Stat
          testId="stat-degraded"
          label="enrichment degraded"
          value={percent(metrics.enrichment.degraded_share)}
          caption={
            metrics.enrichment.degraded === 0
              ? "every source answered"
              : `${metrics.enrichment.degraded} of ${metrics.decisions.triaged} incomplete`
          }
        />
      </section>

      <p className="mt-3 text-sm text-ink-400" data-testid="latency-note">
        <PlainText value={metrics.notes.latency ?? ""} />
      </p>

      <div className="mt-6 grid grid-cols-1 gap-5 lg:grid-cols-3">
        <section className="panel lg:col-span-2">
          <div className="panel-head">
            <h2 className="text-sm font-semibold text-ink-100">Alerts per hour</h2>
            <span className="text-xs text-ink-500">
              {alerts.unavailable ? "unavailable" : "by each alert's own clock"}
            </span>
          </div>
          <div className="px-4 py-4">
            {alerts.unavailable ? (
              <Banner tone="warn" heading="the alert store did not answer">
                <PlainText value={alerts.unavailable} />
              </Banner>
            ) : (
              <Histogram buckets={alerts.buckets ?? []} />
            )}
            <p className="mt-3 text-xs text-ink-500">
              <PlainText value={metrics.notes.alerts_clock ?? ""} />
            </p>
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2 className="text-sm font-semibold text-ink-100">Decisions</h2>
            <span className="text-xs text-ink-500">{metrics.decisions.triaged} triaged</span>
          </div>
          <dl className="divide-y divide-ink-800" data-testid="decisions">
            {Object.entries(metrics.decisions.by_decision).length === 0 ? (
              <p className="px-4 py-4 text-sm text-ink-400">Nothing triaged yet.</p>
            ) : (
              Object.entries(metrics.decisions.by_decision).map(([decision, count]) => (
                <Row key={decision} term={decision.replace(/_/g, " ")}>
                  {count}
                  <span className="ml-2 text-xs text-ink-500">
                    {percent(count / Math.max(1, metrics.decisions.triaged))}
                  </span>
                </Row>
              ))
            )}
          </dl>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2 className="text-sm font-semibold text-ink-100">The gateway</h2>
            <span className="text-xs text-ink-500">which model answered</span>
          </div>
          <dl className="divide-y divide-ink-800" data-testid="models">
            {Object.entries(metrics.models.answered_by).length === 0 ? (
              <p className="px-4 py-4 text-sm text-ink-400">No model has answered yet.</p>
            ) : (
              Object.entries(metrics.models.answered_by).map(([model, count]) => (
                <Row key={model} term={model}>
                  {count}
                </Row>
              ))
            )}
            <Row term="fell back to the secondary">{metrics.models.used_fallback}</Row>
            <Row term="retried after a bad verdict">{metrics.models.retried}</Row>
          </dl>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2 className="text-sm font-semibold text-ink-100">The approval gate</h2>
            <span className="text-xs text-ink-500">refusals first</span>
          </div>
          <dl className="divide-y divide-ink-800" data-testid="gate">
            <Row term="executions refused">{metrics.gate.executions_refused}</Row>
            <Row term="approvals granted">{metrics.gate.approvals_granted}</Row>
            <Row term="approvals rejected">{metrics.gate.approvals_rejected}</Row>
            <Row term="executions run (sandbox)">{metrics.gate.executions_run}</Row>
            <Row term="audit entries">
              {metrics.audit_entries}{" "}
              <span
                className={
                  metrics.audit_intact ? "text-signal-low" : "text-signal-critical"
                }
                data-testid="audit-state"
              >
                {metrics.audit_intact ? "chain INTACT" : "chain TAMPERED"}
              </span>
            </Row>
          </dl>
          <p className="px-4 py-3 text-xs text-ink-500">
            <Link href="/audit" className="underline hover:text-ink-300">
              Walk the chain yourself
            </Link>
          </p>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2 className="text-sm font-semibold text-ink-100">Traces</h2>
            <span className="text-xs text-ink-500">one per incident</span>
          </div>
          <div className="px-4 py-4 text-sm text-ink-400" data-testid="tracing">
            {metrics.tracing.configured && metrics.tracing.host ? (
              <p>
                Per-incident traces - enrich, correlate, triage, plan, with cost
                and latency on each span - are in Langfuse at{" "}
                <a
                  href={metrics.tracing.host}
                  className="font-mono text-xs underline hover:text-ink-200"
                  rel="noreferrer noopener"
                  target="_blank"
                >
                  <PlainText value={metrics.tracing.host} />
                </a>
                . Each incident page carries its own trace id.
              </p>
            ) : (
              <p>
                Langfuse is not configured on this API, so traces are not being
                recorded. The numbers above come from stored results either way.
              </p>
            )}
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <h2 className="text-sm font-semibold text-ink-100">Enrichment</h2>
            <span className="text-xs text-ink-500">when intel went missing</span>
          </div>
          <dl className="divide-y divide-ink-800" data-testid="enrichment">
            <Row term="incidents with incomplete enrichment">
              {metrics.enrichment.degraded}
            </Row>
            <Row term="mean confidence penalty">
              {metrics.enrichment.mean_confidence_penalty === null
                ? "none applied"
                : metrics.enrichment.mean_confidence_penalty.toFixed(2)}
            </Row>
            {Object.entries(metrics.enrichment.failed_sources).map(([source, count]) => (
              <Row key={source} term={`${source} failed`}>
                {count}
              </Row>
            ))}
          </dl>
        </section>

        <section className="panel lg:col-span-3">
          <div className="panel-head">
            <h2 className="text-sm font-semibold text-ink-100">The last eval</h2>
            <span className="text-xs text-ink-500">
              {evaluation ? evaluation.report : "none saved"}
            </span>
          </div>
          <div className="px-4 py-4">
            {evaluation === null ? (
              <Banner tone="info" heading="no eval report has been saved">
                <PlainText value={metrics.notes.evaluation ?? ""} />
              </Banner>
            ) : (
              <div data-testid="evaluation">
                <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
                  <Figure label="severity agreement">
                    {percent(evaluation.severity_agreement)}
                  </Figure>
                  <Figure label="within one rank">
                    {percent(evaluation.severity_within_one)}
                  </Figure>
                  <Figure label="false positives">
                    {percent(evaluation.false_positive_rate)}
                  </Figure>
                  <Figure label="false negatives">
                    {percent(evaluation.false_negative_rate)}
                  </Figure>
                  <Figure label="mean time to triage">
                    {evaluation.mean_seconds_to_triage.toFixed(2)}s
                  </Figure>
                  <Figure label="result">
                    <span
                      className={evaluation.passed ? "text-signal-low" : "text-signal-critical"}
                    >
                      {evaluation.passed ? "PASS" : "FAIL"}
                    </span>
                  </Figure>
                </div>
                <p className="mt-4 text-xs text-ink-400">
                  Ran in <PlainText value={evaluation.mode} /> mode against{" "}
                  <PlainText value={evaluation.model} />
                  {evaluation.generated_at ? ` at ${clockTime(evaluation.generated_at)}` : ""}.
                </p>
                <p className="mt-2 max-w-3xl text-xs text-signal-medium">
                  <PlainText value={evaluation.dataset} />
                </p>
              </div>
            )}
          </div>
        </section>
      </div>
    </main>
  );
}

function fixed(value: number | null | undefined, places: number): string {
  if (value === null || value === undefined) return "-";
  return value.toFixed(places);
}

function seconds(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "-";
  return (ms / 1000).toFixed(2);
}

function Stat({
  label,
  value,
  caption,
  testId,
}: {
  label: string;
  value: string;
  caption: string;
  testId: string;
}) {
  return (
    <div className="panel px-4 py-3" data-testid={testId}>
      <p className="label">{label}</p>
      <p className="mt-1 font-mono text-2xl text-ink-100" data-testid={`${testId}-value`}>
        {value}
      </p>
      <p className="mt-1 text-xs text-ink-500">
        <PlainText value={caption} />
      </p>
    </div>
  );
}

function Row({ term, children }: { term: string; children: React.ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3 px-4 py-2">
      <dt className="text-sm text-ink-400">
        <PlainText value={term} />
      </dt>
      <dd className="font-mono text-sm text-ink-100">{children}</dd>
    </div>
  );
}

function Figure({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <p className="label">{label}</p>
      <p className="mt-1 font-mono text-xl text-ink-100">{children}</p>
    </div>
  );
}

/**
 * Alerts per hour, as bars.
 *
 * Each bar carries its own count as text and the list has a table-shaped
 * accessible name, so the shape is a convenience and never the only way to
 * read the number.
 */
function Histogram({ buckets }: { buckets: { hour: string; alerts: number }[] }) {
  if (buckets.length === 0) {
    return <p className="text-sm text-ink-400">No alerts are stored yet.</p>;
  }
  const peak = Math.max(...buckets.map((b) => b.alerts));
  return (
    <ol className="space-y-1" data-testid="histogram">
      {buckets.map((bucket) => (
        <li key={bucket.hour} className="flex items-center gap-3">
          <span className="w-32 shrink-0 font-mono text-xs text-ink-400">
            {clockTime(bucket.hour)}
          </span>
          <span className="flex h-4 flex-1 items-center">
            <span
              className="h-2 rounded-sm bg-signal-info/60"
              style={{ width: `${Math.max(2, (bucket.alerts / peak) * 100)}%` }}
              aria-hidden="true"
            />
          </span>
          <span className="w-16 shrink-0 text-right font-mono text-xs text-ink-200">
            {bucket.alerts}
          </span>
        </li>
      ))}
    </ol>
  );
}
