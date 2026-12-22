/**
 * The confirm step.
 *
 * Its job is to make "I approved something other than what I was looking at"
 * impossible, so the tests are about what it shows (the whole plan hash,
 * every target) and what it demands (a credential, and a reason when the
 * action is a rejection).
 */

import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { ConfirmAction } from "@/components/ConfirmAction";

const HASH = "c6c07706e803eecb2edd4576a89389d6ac09de64e852b9d6a565d2d4cc38a04c";

const TARGETS = [
  { tool: "block_ip", target: "185.220.101.47", reversibility: "reversible", needsSenior: false },
  {
    tool: "isolate_host",
    target: "ws-fin-07",
    reversibility: "reversible_with_disruption",
    needsSenior: false,
  },
];

function setup(props: Partial<React.ComponentProps<typeof ConfirmAction>> = {}) {
  const onConfirm = vi.fn();
  render(
    <ConfirmAction
      label="Approve"
      verb="approve"
      title="Approve this containment plan"
      planHash={HASH}
      targets={TARGETS}
      onConfirm={onConfirm}
      {...props}
    />,
  );
  return { onConfirm, user: userEvent.setup() };
}

describe("ConfirmAction", () => {
  it("does nothing until the dialog is opened", async () => {
    setup();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("shows the plan hash in full, not truncated", async () => {
    const { user } = setup();
    await user.click(screen.getByTestId("open-approve"));
    expect(screen.getByTestId("confirm-plan-hash")).toHaveTextContent(HASH);
  });

  it("lists every target", async () => {
    const { user } = setup();
    await user.click(screen.getByTestId("open-approve"));
    const rows = screen.getAllByTestId("confirm-target");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("185.220.101.47");
    expect(rows[1]).toHaveTextContent("ws-fin-07");
  });

  it("renders an injected target as text", async () => {
    const { user } = setup({
      targets: [
        {
          tool: "block_ip",
          target: "<img src=x onerror=alert(1)>",
          reversibility: "reversible",
          needsSenior: false,
        },
      ],
    });
    await user.click(screen.getByTestId("open-approve"));
    const row = screen.getByTestId("confirm-target");
    expect(row.querySelector("img")).toBeNull();
    expect(row).toHaveTextContent("<img src=x onerror=alert(1)>");
  });

  it("will not confirm without a credential", async () => {
    const { user } = setup();
    await user.click(screen.getByTestId("open-approve"));
    expect(screen.getByTestId("confirm-approve")).toBeDisabled();
  });

  it("confirms once a credential is typed", async () => {
    const { user, onConfirm } = setup();
    await user.click(screen.getByTestId("open-approve"));
    await user.type(screen.getByTestId("confirm-credential"), "approve-token-bbbb");
    await user.click(screen.getByTestId("confirm-approve"));
    expect(onConfirm).toHaveBeenCalledWith({ credential: "approve-token-bbbb", reason: "" });
  });

  it("keeps the credential out of the DOM as readable text", async () => {
    const { user } = setup();
    await user.click(screen.getByTestId("open-approve"));
    const field = screen.getByTestId("confirm-credential");
    await user.type(field, "approve-token-bbbb");
    expect(field).toHaveAttribute("type", "password");
    expect(field).toHaveAttribute("autocomplete", "off");
  });

  it("forgets the credential when the dialog closes", async () => {
    const { user } = setup();
    await user.click(screen.getByTestId("open-approve"));
    await user.type(screen.getByTestId("confirm-credential"), "secret-value");
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await user.click(screen.getByTestId("open-approve"));
    expect(screen.getByTestId("confirm-credential")).toHaveValue("");
  });

  it("requires a reason to reject", async () => {
    const { user, onConfirm } = setup({ verb: "reject", label: "Reject", requireReason: true });
    await user.click(screen.getByTestId("open-reject"));
    await user.type(screen.getByTestId("confirm-credential"), "approve-token-bbbb");
    expect(screen.getByTestId("confirm-reject")).toBeDisabled();
    await user.type(screen.getByTestId("confirm-reason"), "the host is a honeypot");
    await user.click(screen.getByTestId("confirm-reject"));
    expect(onConfirm).toHaveBeenCalledWith({
      credential: "approve-token-bbbb",
      reason: "the host is a honeypot",
    });
  });

  it("warns when a senior credential is needed", async () => {
    const { user } = setup({ needsSenior: true });
    await user.click(screen.getByTestId("open-approve"));
    expect(screen.getByText(/needs a senior credential/)).toBeInTheDocument();
  });

  it("closes on Escape without confirming", async () => {
    const { user, onConfirm } = setup();
    await user.click(screen.getByTestId("open-approve"));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("is a labelled modal dialog", async () => {
    const { user } = setup();
    await user.click(screen.getByTestId("open-approve"));
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(dialog).toHaveAccessibleName("Approve this containment plan");
  });

  it("cannot be opened at all when the action is disabled", async () => {
    setup({ disabled: true });
    expect(screen.getByTestId("open-approve")).toBeDisabled();
  });
});
