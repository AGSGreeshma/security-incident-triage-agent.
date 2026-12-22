/**
 * The incident queue.
 *
 * It is the screen an analyst leaves open, so the tests cover what it has to
 * get right when nobody is watching it closely: the order, the filters, the
 * "enrichment incomplete" badge, and what it does when the API stops
 * answering.
 */

import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import QueuePage from "@/app/queue/page";
import type { IncidentRow } from "@/lib/types";

const incidents = vi.fn();
vi.mock("@/lib/api", () => ({
  api: {
    incidents: (...args: unknown[]) => incidents(...args),
  },
  signOut: vi.fn(),
}));

function row(overrides: Partial<IncidentRow> = {}): IncidentRow {
  return {
    id: "INC-aaaa0001",
    alerts: 18,
    first_seen: "2026-03-14T09:00:00Z",
    last_seen: "2026-03-14T09:40:00Z",
    severity: "critical",
    decision: "needs_action",
    confidence: 0.98,
    plan_status: "proposed",
    plan_hash: "c6c07706e803eecb2edd4576a89389d6",
    needs_senior_approval: false,
    enrichment_complete: true,
    failed_sources: [],
    ...overrides,
  };
}

function served(rows: IncidentRow[]) {
  incidents.mockResolvedValue({ ok: true, status: 200, data: { count: rows.length, incidents: rows } });
}

describe("QueuePage", () => {
  beforeEach(() => {
    incidents.mockReset();
  });

  it("lists incidents", async () => {
    served([row(), row({ id: "INC-bbbb0002", severity: "low", decision: "auto_close" })]);
    render(<QueuePage />);
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(2));
  });

  it("keeps the order the server gave", async () => {
    served([
      row({ id: "INC-worst", severity: "critical" }),
      row({ id: "INC-middling", severity: "medium" }),
      row({ id: "INC-quiet", severity: "low" }),
    ]);
    render(<QueuePage />);
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(3));
    const ids = screen.getAllByTestId("queue-row").map((r) => r.textContent?.slice(0, 12));
    expect(ids[0]).toContain("INC-worst");
    expect(ids[2]).toContain("INC-quiet");
  });

  it("badges an incident whose enrichment was incomplete", async () => {
    served([row({ enrichment_complete: false, failed_sources: ["misp", "virustotal"] })]);
    render(<QueuePage />);
    const badge = await screen.findByText("enrichment incomplete");
    expect(badge.closest("[title]")).toHaveAttribute(
      "title",
      expect.stringContaining("misp"),
    );
  });

  it("badges a plan that needs senior approval", async () => {
    served([row({ needs_senior_approval: true })]);
    render(<QueuePage />);
    expect(await screen.findByText("senior")).toBeInTheDocument();
  });

  it("filters by decision", async () => {
    served([
      row({ id: "INC-act", decision: "needs_action" }),
      row({ id: "INC-closed", decision: "auto_close", severity: "low" }),
    ]);
    const user = userEvent.setup();
    render(<QueuePage />);
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(2));
    await user.click(screen.getByRole("button", { name: "auto closed" }));
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(1));
    expect(screen.getByText("INC-closed")).toBeInTheDocument();
  });

  it("filters by severity", async () => {
    served([row({ id: "INC-crit" }), row({ id: "INC-low", severity: "low" })]);
    const user = userEvent.setup();
    render(<QueuePage />);
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(2));
    await user.click(screen.getByRole("button", { name: "low" }));
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(1));
    expect(screen.getByText("INC-low")).toBeInTheDocument();
  });

  it("can show only the incidents nothing has judged", async () => {
    served([row({ id: "INC-judged" }), row({ id: "INC-new", decision: null, severity: null })]);
    const user = userEvent.setup();
    render(<QueuePage />);
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(2));
    await user.click(screen.getByRole("button", { name: "not triaged" }));
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(1));
    expect(screen.getByText("INC-new")).toBeInTheDocument();
  });

  it("explains an empty queue rather than showing a blank page", async () => {
    served([]);
    render(<QueuePage />);
    expect(await screen.findByText(/No incidents have been correlated yet/)).toBeInTheDocument();
  });

  it("explains an empty filter result differently", async () => {
    served([row({ severity: "critical" })]);
    const user = userEvent.setup();
    render(<QueuePage />);
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(1));
    await user.click(screen.getByRole("button", { name: "info" }));
    expect(await screen.findByText("No incident matches these filters.")).toBeInTheDocument();
  });

  it("shows the server's refusal when the API is unreachable", async () => {
    incidents.mockResolvedValue({
      ok: false,
      status: 503,
      detail: "the triage API could not be reached. Nothing was changed.",
      body: null,
      unreachable: true,
    });
    render(<QueuePage />);
    const banners = await screen.findAllByText(/the triage API could not be reached/);
    expect(banners.length).toBeGreaterThan(0);
    expect(screen.getByRole("status")).toHaveTextContent("Nothing was changed.");
  });

  it("shows a session refusal without inventing a reason", async () => {
    incidents.mockResolvedValue({
      ok: false,
      status: 401,
      detail: "your session has ended; sign in again",
      body: null,
      unreachable: false,
    });
    render(<QueuePage />);
    expect(await screen.findByText("your session was refused")).toBeInTheDocument();
  });

  it("renders an injected incident id as text", async () => {
    served([row({ id: "<script>alert(1)</script>" })]);
    const { container } = render(<QueuePage />);
    await waitFor(() => expect(screen.getAllByTestId("queue-row")).toHaveLength(1));
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText("<script>alert(1)</script>")).toBeInTheDocument();
  });

  it("notes when some incidents need a human", async () => {
    served([row({ decision: "needs_human", severity: "medium" })]);
    render(<QueuePage />);
    expect(await screen.findByText("some incidents need a human")).toBeInTheDocument();
  });

  it("links each incident to its detail screen", async () => {
    served([row({ id: "INC-aaaa0001" })]);
    render(<QueuePage />);
    const first = await screen.findByTestId("queue-row");
    expect(within(first).getByRole("link")).toHaveAttribute("href", "/incidents/INC-aaaa0001");
  });
});
