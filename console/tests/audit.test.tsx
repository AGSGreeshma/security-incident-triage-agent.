/**
 * The audit viewer.
 *
 * Verify is the screen's reason to exist, so the tests cover both answers:
 * INTACT with the head it checked, and TAMPERED with the first entry that
 * does not add up. The console reports; it does not walk the chain itself.
 */

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import AuditPage from "@/app/audit/page";
import type { AuditEntryView } from "@/lib/types";

const audit = vi.fn();
const verify = vi.fn();

vi.mock("@/lib/api", () => ({
  api: {
    audit: (...args: unknown[]) => audit(...args),
    verify: () => verify(),
  },
  signOut: vi.fn(),
}));

function entry(overrides: Partial<AuditEntryView> = {}): AuditEntryView {
  return {
    seq: 7,
    ts: "2026-03-14T10:05:00Z",
    kind: "approval_granted",
    actor: "analyst:sam@gamma.local",
    incident_id: "INC-aaaa0001",
    plan_hash: "c6c07706e803eecb",
    payload: { plan_id: "PLAN-1", approver: "analyst:sam@gamma.local" },
    payload_hash: "6081bdea08a60972".padEnd(64, "0"),
    prev_hash: "92fa4c9e662b6e86".padEnd(64, "0"),
    hash: "9a7002d70ad9770a".padEnd(64, "0"),
    ...overrides,
  };
}

function served(entries: AuditEntryView[], count = entries.length) {
  audit.mockResolvedValue({ ok: true, status: 200, data: { count, entries } });
}

describe("AuditPage", () => {
  beforeEach(() => {
    audit.mockReset();
    verify.mockReset();
  });

  it("lists entries", async () => {
    served([entry(), entry({ seq: 8, kind: "execution_completed" })]);
    render(<AuditPage />);
    await waitFor(() => expect(screen.getAllByTestId("audit-row")).toHaveLength(2));
  });

  it("reports an intact chain", async () => {
    served([entry()]);
    verify.mockResolvedValue({
      ok: true,
      status: 200,
      data: {
        ok: true,
        reason: "",
        detail: "",
        entries_checked: 79,
        head_hash: "9a7002d70ad9770a6f9da15698e9e2ca",
        expected_head: null,
        first_bad_seq: null,
        first_bad_hash: null,
        checkpoint: { seq: 76 },
        entry_count: 79,
      },
    });
    const user = userEvent.setup();
    render(<AuditPage />);
    await user.click(screen.getByTestId("verify"));
    expect(await screen.findByText("INTACT")).toBeInTheDocument();
    expect(screen.getByTestId("verify-result")).toHaveTextContent("79 entries checked");
  });

  it("reports a tampered chain and names the first broken entry", async () => {
    served([entry()]);
    verify.mockResolvedValue({
      ok: true,
      status: 200,
      data: {
        ok: false,
        reason: "payload_tampered",
        detail: "entry 7 payload hashes to 236f9644..., recorded as 6081bdea...",
        entries_checked: 79,
        head_hash: null,
        expected_head: null,
        first_bad_seq: 7,
        first_bad_hash: "236f96445c89fe60",
        checkpoint: null,
        entry_count: 79,
      },
    });
    const user = userEvent.setup();
    render(<AuditPage />);
    await user.click(screen.getByTestId("verify"));
    expect(await screen.findByText("TAMPERED")).toBeInTheDocument();
    expect(screen.getByTestId("verify-result")).toHaveTextContent("payload_tampered");
    expect(screen.getByText(/seq 7/)).toBeInTheDocument();
  });

  it("warns when nothing has been checkpointed", async () => {
    served([entry()]);
    verify.mockResolvedValue({
      ok: true,
      status: 200,
      data: {
        ok: true,
        reason: "",
        detail: "",
        entries_checked: 3,
        head_hash: "abc",
        expected_head: null,
        first_bad_seq: null,
        first_bad_hash: null,
        checkpoint: null,
        entry_count: 3,
      },
    });
    const user = userEvent.setup();
    render(<AuditPage />);
    await user.click(screen.getByTestId("verify"));
    expect(await screen.findByText(/a chain whose tail was cut would still verify/)).toBeInTheDocument();
  });

  it("relays a refusal from the verify endpoint", async () => {
    served([entry()]);
    verify.mockResolvedValue({
      ok: false,
      status: 401,
      detail: "your session has ended; sign in again",
      body: null,
      unreachable: false,
    });
    const user = userEvent.setup();
    render(<AuditPage />);
    await user.click(screen.getByTestId("verify"));
    expect(await screen.findByText("your session was refused")).toBeInTheDocument();
  });

  it("filters by incident", async () => {
    served([entry()]);
    const user = userEvent.setup();
    render(<AuditPage />);
    await waitFor(() => expect(audit).toHaveBeenCalled());
    await user.type(screen.getByTestId("audit-filter"), "INC-bbbb0002");
    await waitFor(() =>
      expect(audit).toHaveBeenLastCalledWith({
        limit: 25,
        offset: 0,
        incident_id: "INC-bbbb0002",
      }),
    );
  });

  it("opens an entry's payload", async () => {
    served([entry()]);
    const user = userEvent.setup();
    render(<AuditPage />);
    await user.click(await screen.findByTestId("audit-row"));
    const detail = await screen.findByTestId("audit-detail");
    expect(detail).toHaveTextContent("plan_id");
    expect(detail).toHaveTextContent("PLAN-1");
  });

  it("renders an injected payload value as text", async () => {
    served([entry({ payload: { note: "<script>alert(1)</script>" } })]);
    const user = userEvent.setup();
    const { container } = render(<AuditPage />);
    await user.click(await screen.findByTestId("audit-row"));
    expect(await screen.findByText("<script>alert(1)</script>")).toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();
  });

  it("says an empty log is not a tampered one", async () => {
    served([]);
    render(<AuditPage />);
    expect(await screen.findByText(/A new system is not a tampered one/)).toBeInTheDocument();
  });

  it("pages forward only when a full page came back", async () => {
    served([entry()], 1);
    render(<AuditPage />);
    await waitFor(() => expect(screen.getAllByTestId("audit-row")).toHaveLength(1));
    expect(screen.getByTestId("audit-next")).toBeDisabled();
  });
});
