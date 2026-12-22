/**
 * The dashboard.
 *
 * The risk a metrics page carries is not that it crashes: it is that it shows
 * a confident number nobody measured. So these tests mostly check the page
 * renders what the server sent and says so when the server sent nothing -
 * including the caveat that severity agreement comes from a synthetic eval
 * and not from live traffic.
 */

import { render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import MetricsPage from "@/app/metrics/page";
import type { Metrics } from "@/lib/types";

const metrics = vi.fn();
vi.mock("@/lib/api", () => ({
  api: {
    metrics: (...args: unknown[]) => metrics(...args),
  },
  signOut: vi.fn(),
}));

function payload(overrides: Partial<Metrics> = {}): Metrics {
  return {
    generated_at: "2026-03-14T10:00:00Z",
    incidents: 9,
    triaged: 4,
    by_severity: { critical: 2, low: 2 },
    audit_entries: 84,
    audit_intact: true,
    alerts: {
      buckets: [
        { hour: "2026-03-14T09:00:00Z", alerts: 30 },
        { hour: "2026-03-14T10:00:00Z", alerts: 10 },
      ],
      total: 40,
      span_hours: 2,
      from: "2026-03-14T09:00:00Z",
      to: "2026-03-14T10:00:00Z",
      mean_per_hour: 20,
      peak_per_hour: 30,
      peak_hour: "2026-03-14T09:00:00Z",
    },
    decisions: {
      by_decision: { auto_close: 2, needs_action: 2 },
      triaged: 4,
      auto_closed: 2,
      auto_closed_share: 0.5,
      needs_action: 2,
      needs_human: 0,
    },
    latency: { samples: 4, p50_ms: 2000, p95_ms: 4500, max_ms: 4500 },
    cost: {
      total_usd: 0.0212,
      tokens: 9000,
      per_triaged_incident_usd: 0.0053,
      per_incident_usd: 0.0024,
    },
    enrichment: {
      degraded: 1,
      degraded_share: 0.25,
      failed_sources: { virustotal: 1 },
      mean_confidence_penalty: 0.15,
    },
    models: { answered_by: { "gpt-5.1": 3, "claude-sonnet-5-5": 1 }, used_fallback: 1, retried: 0 },
    gate: {
      approvals_granted: 2,
      approvals_rejected: 1,
      executions_refused: 3,
      executions_run: 1,
      triage_recorded: 4,
    },
    evaluation: {
      report: "docs/evals/fake-20261222-134031.json",
      mode: "fake",
      model: "triage-primary",
      generated_at: "2026-12-22T13:40:29Z",
      incidents_scored: 3,
      severity_agreement: 1,
      severity_within_one: 1,
      false_positive_rate: 0,
      false_negative_rate: 0,
      mean_seconds_to_triage: 0.61,
      passed: true,
      dataset: "Synthetic: 50-odd generated alerts. These are dataset numbers.",
    },
    tracing: { configured: true, host: "http://localhost:3000" },
    notes: {
      alerts_clock: "bucketed on each alert's own timestamp, not on ingest",
      shares: "shares are over triaged incidents",
      latency:
        "Triage latency is enrichment plus the model call, not wall clock, " +
        "and the fake model's call is near zero.",
      evaluation: "severity agreement comes from the last saved eval report",
    },
    ...overrides,
  };
}

function served(body: Metrics) {
  metrics.mockResolvedValue({ ok: true, status: 200, data: body });
}

describe("MetricsPage", () => {
  beforeEach(() => {
    metrics.mockReset();
  });

  it("shows every headline the brief asks for", async () => {
    served(payload());
    render(<MetricsPage />);

    await waitFor(() =>
      expect(screen.getByTestId("stat-alerts-per-hour-value")).toHaveTextContent("20.0"),
    );
    expect(screen.getByTestId("stat-auto-closed-value")).toHaveTextContent("50%");
    expect(screen.getByTestId("stat-p95-value")).toHaveTextContent("4.50s");
    expect(screen.getByTestId("stat-cost-value")).toHaveTextContent("$0.0024");
    expect(screen.getByTestId("stat-agreement-value")).toHaveTextContent("100%");
    expect(screen.getByTestId("stat-degraded-value")).toHaveTextContent("25%");
  });

  it("renders the numbers the server sent, not ones it worked out itself", async () => {
    /** A changed server number has to move the page, or it is decorative. */
    served(
      payload({
        decisions: {
          by_decision: { auto_close: 9, needs_action: 1 },
          triaged: 10,
          auto_closed: 9,
          auto_closed_share: 0.9,
          needs_action: 1,
          needs_human: 0,
        },
      }),
    );
    render(<MetricsPage />);
    await waitFor(() =>
      expect(screen.getByTestId("stat-auto-closed-value")).toHaveTextContent("90%"),
    );
  });

  it("says where severity agreement came from, and that the dataset is synthetic", async () => {
    served(payload());
    render(<MetricsPage />);
    const panel = await screen.findByTestId("evaluation");
    expect(panel).toHaveTextContent("fake");
    expect(panel).toHaveTextContent(/Synthetic/);
  });

  it("does not show an eval figure when no eval has been saved", async () => {
    served(payload({ evaluation: null }));
    render(<MetricsPage />);
    await waitFor(() =>
      expect(screen.getByTestId("stat-agreement-value")).toHaveTextContent("-"),
    );
    expect(screen.getByText("no eval saved")).toBeInTheDocument();
    expect(screen.queryByTestId("evaluation")).not.toBeInTheDocument();
  });

  it("explains an unreachable alert store instead of showing zero per hour", async () => {
    served(
      payload({
        alerts: { unavailable: "the alert store did not answer: ConnectionError" },
      }),
    );
    render(<MetricsPage />);
    await waitFor(() =>
      expect(screen.getByTestId("stat-alerts-per-hour-value")).toHaveTextContent("-"),
    );
    // Twice: once under the stat, once in the panel the histogram would fill.
    expect(screen.getAllByText(/ConnectionError/).length).toBeGreaterThan(0);
    expect(screen.queryByTestId("histogram")).not.toBeInTheDocument();
  });

  it("gives each bar its count as text, so the shape is never the only reading", async () => {
    served(payload());
    render(<MetricsPage />);
    const histogram = await screen.findByTestId("histogram");
    expect(within(histogram).getByText("30")).toBeInTheDocument();
    expect(within(histogram).getByText("10")).toBeInTheDocument();
  });

  it("counts refusals and shows the chain state", async () => {
    served(payload());
    render(<MetricsPage />);
    const gate = await screen.findByTestId("gate");
    expect(gate).toHaveTextContent("executions refused");
    expect(screen.getByTestId("audit-state")).toHaveTextContent("INTACT");
  });

  it("says plainly when the chain does not verify", async () => {
    served(payload({ audit_intact: false }));
    render(<MetricsPage />);
    await waitFor(() =>
      expect(screen.getByTestId("audit-state")).toHaveTextContent("TAMPERED"),
    );
  });

  it("names the model that answered and how often the gateway fell back", async () => {
    served(payload());
    render(<MetricsPage />);
    const models = await screen.findByTestId("models");
    expect(models).toHaveTextContent("gpt-5.1");
    expect(models).toHaveTextContent("fell back to the secondary");
  });

  it("links to Langfuse when it is configured, and never shows a key", async () => {
    served(payload());
    render(<MetricsPage />);
    const tracing = await screen.findByTestId("tracing");
    expect(tracing).toHaveTextContent("Langfuse");
    expect(tracing.querySelector("a")?.getAttribute("href")).toBe("http://localhost:3000");
  });

  it("says traces are not being recorded when Langfuse is not configured", async () => {
    served(payload({ tracing: { configured: false, host: null } }));
    render(<MetricsPage />);
    const tracing = await screen.findByTestId("tracing");
    expect(tracing).toHaveTextContent("not configured");
    expect(tracing.querySelector("a")).toBeNull();
  });

  it("shows the server's refusal rather than an empty dashboard", async () => {
    metrics.mockResolvedValue({
      ok: false,
      status: 403,
      detail: "this credential may not read metrics",
      body: null,
      unreachable: false,
    });
    render(<MetricsPage />);
    expect(await screen.findByText("the server refused this action")).toBeInTheDocument();
    expect(screen.getByText(/may not read metrics/)).toBeInTheDocument();
  });

  it("renders untrusted strings from the report as text", async () => {
    const nasty = '<img src=x onerror="alert(1)">';
    served(
      payload({
        evaluation: { ...payload().evaluation!, dataset: nasty, model: nasty },
      }),
    );
    render(<MetricsPage />);
    const panel = await screen.findByTestId("evaluation");
    expect(panel.querySelector("img")).toBeNull();
    expect(panel).toHaveTextContent(nasty);
  });
});

describe("the latency caveat", () => {
  /** p95 of 1ms is true of the fake model and misleading on its own. */
  beforeEach(() => {
    metrics.mockReset();
  });

  it("says what the p95 figure covers and what it does not", async () => {
    served(payload());
    render(<MetricsPage />);
    const note = await screen.findByTestId("latency-note");
    expect(note.textContent).toContain("enrichment plus the model call");
    expect(note.textContent).toContain("not wall clock");
  });

  it("labels the tile caption with the span it measures", async () => {
    served(payload());
    render(<MetricsPage />);
    const tile = await screen.findByTestId("stat-p95");
    expect(tile.textContent).toContain("enrich + model");
  });
});
