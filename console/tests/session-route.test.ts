// @vitest-environment node
/**
 * Sign-in, server side.
 *
 * The rule is that the token never reaches the browser in a readable form,
 * so the tests check where it goes: into an httpOnly, SameSite=Strict
 * cookie, and nowhere in the response body.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

const jar = {
  store: new Map<string, { value: string; options: Record<string, unknown> }>(),
  get(name: string) {
    const found = this.store.get(name);
    return found ? { name, value: found.value } : undefined;
  },
  set(name: string, value: string, options: Record<string, unknown>) {
    this.store.set(name, { value, options });
  },
  delete(name: string) {
    this.store.delete(name);
  },
};

vi.mock("next/headers", () => ({ cookies: async () => jar }));

const { POST, DELETE, GET } = await import("@/app/api/session/route");

function post(body: unknown): Request {
  return new Request("http://localhost:3001/api/session", {
    method: "POST",
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

describe("POST /api/session", () => {
  beforeEach(() => {
    jar.store.clear();
    vi.restoreAllMocks();
  });

  it("checks the token against the API before accepting it", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    const response = await POST(post({ token: "read-token-aaaa" }));
    expect(response.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledOnce();
    const [, init] = fetchMock.mock.calls[0];
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer read-token-aaaa");
  });

  it("stores the token in an httpOnly, same-site cookie", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 200 })));
    await POST(post({ token: "read-token-aaaa" }));
    const stored = jar.store.get("triage_analyst");
    expect(stored?.value).toBe("read-token-aaaa");
    expect(stored?.options.httpOnly).toBe(true);
    expect(stored?.options.sameSite).toBe("strict");
  });

  it("never echoes the token back", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 200 })));
    const response = await POST(post({ token: "read-token-aaaa" }));
    expect(await response.text()).not.toContain("read-token-aaaa");
  });

  it("refuses a token the API rejects, and stores nothing", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("{}", { status: 401 })));
    const response = await POST(post({ token: "wrong" }));
    expect(response.status).toBe(401);
    expect(jar.store.size).toBe(0);
  });

  it("says plainly when the API cannot be reached", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("ECONNREFUSED")));
    const response = await POST(post({ token: "read-token-aaaa" }));
    expect(response.status).toBe(503);
    expect(await response.text()).toContain("could not be reached");
    expect(jar.store.size).toBe(0);
  });

  it("rejects an empty token without calling the API", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const response = await POST(post({ token: "   " }));
    expect(response.status).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects a body that is not JSON", async () => {
    const response = await POST(post("not json at all"));
    expect(response.status).toBe(400);
  });
});

describe("the rest of the session route", () => {
  it("signs out by dropping the cookie", async () => {
    jar.set("triage_analyst", "read-token-aaaa", {});
    await DELETE();
    expect(jar.store.size).toBe(0);
  });

  it("reports whether a session exists without revealing it", async () => {
    jar.set("triage_analyst", "read-token-aaaa", {});
    const body = await (await GET()).text();
    expect(body).toContain('"signedIn":true');
    expect(body).not.toContain("read-token-aaaa");
  });
});
