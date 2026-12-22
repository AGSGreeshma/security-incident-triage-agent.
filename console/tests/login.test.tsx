/**
 * The login screen.
 *
 * The token is posted once and never kept anywhere a script can read it, so
 * the tests check where it goes and what happens when it is refused.
 */

import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import LoginPage from "@/app/login/page";

describe("LoginPage", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("will not submit an empty token", () => {
    render(<LoginPage />);
    expect(screen.getByTestId("sign-in")).toBeDisabled();
  });

  it("posts the token to the console's own server, not to the API", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();
    render(<LoginPage />);
    await user.type(screen.getByTestId("token"), "read-token-aaaa");
    await user.click(screen.getByTestId("sign-in"));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/session", expect.anything()));
  });

  it("masks the token as it is typed", async () => {
    const user = userEvent.setup();
    render(<LoginPage />);
    const field = screen.getByTestId("token");
    await user.type(field, "read-token-aaaa");
    expect(field).toHaveAttribute("type", "password");
  });

  it("shows the server's reason when the token is refused", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(
          new Response(JSON.stringify({ error: "that token was refused" }), { status: 401 }),
        ),
    );
    const user = userEvent.setup();
    render(<LoginPage />);
    await user.type(screen.getByTestId("token"), "wrong");
    await user.click(screen.getByTestId("sign-in"));
    expect(await screen.findByText("that token was refused")).toBeInTheDocument();
  });

  it("says plainly when the API is down", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            error: "the triage API could not be reached. The console cannot sign you in.",
          }),
          { status: 503 },
        ),
      ),
    );
    const user = userEvent.setup();
    render(<LoginPage />);
    await user.type(screen.getByTestId("token"), "read-token-aaaa");
    await user.click(screen.getByTestId("sign-in"));
    expect(await screen.findByText(/could not be reached/)).toBeInTheDocument();
  });

  it("explains that approving needs a different credential", () => {
    render(<LoginPage />);
    expect(screen.getByText(/separate analyst credential/)).toBeInTheDocument();
    expect(screen.getByText(/no service or executor\s+credential/)).toBeInTheDocument();
  });

  it("renders an injected error message as text", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ error: "<script>alert(1)</script>" }), { status: 401 }),
      ),
    );
    const user = userEvent.setup();
    const { container } = render(<LoginPage />);
    await user.type(screen.getByTestId("token"), "x");
    await user.click(screen.getByTestId("sign-in"));
    expect(await screen.findByText("<script>alert(1)</script>")).toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();
  });
});
