// @vitest-environment node
/**
 * The console's one door to the API.
 *
 * Two properties matter. It attaches a credential the browser never sees -
 * the session token by default, the analyst's approval credential when one is
 * supplied for that single request. And it forwards only paths the console
 * actually calls: a handler that proxies anything its scripts name is an open
 * relay into the API with a credential attached.
 */

import { beforeEach, describe, expect, it, vi } from "vitest";

const jar = {
  store: new Map<string, string>(),
  get(name: string) {
    const value = this.store.get(name);
    return value === undefined ? undefined : { name, value };
  },
};

vi.mock("next/headers", () => ({ cookies: async () => jar }));

const { GET, POST } = await import("@/app/api/triage/[...path]/route");

function params(path: string[]) {
  return { params: Promise.resolve({ path }) };
}

function request(url: string, init: RequestInit = {}): Request {
  return new Request(`http://localhost:3001${url}`, init);
}

function okFetch() {
  const mock = vi.fn().mockResolvedValue(
    new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }),
  );
  vi.stubGlobal("fetch", mock);
  return mock;
}

describe("the proxy route", () => {
  beforeEach(() => {
    jar.store.clear();
    jar.store.set("triage_analyst", "read-token-aaaa");
    vi.restoreAllMocks();
  });

  it("forwards an allow-listed path with the session token", async () => {
    const fetchMock = okFetch();
    const response = await GET(request("/api/triage/incidents"), params(["incidents"]));
    expect(response.status).toBe(200);
    const [target, init] = fetchMock.mock.calls[0];
    expect(String(target)).toContain("/incidents");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer read-token-aaaa");
  });

  it("keeps the query string", async () => {
    const fetchMock = okFetch();
    await GET(request("/api/triage/incidents?limit=100"), params(["incidents"]));
    expect(String(fetchMock.mock.calls[0][0])).toContain("limit=100");
  });

  it("uses the approval credential when one is supplied, not the session token", async () => {
    const fetchMock = okFetch();
    await POST(
      request("/api/triage/incidents/INC-1/plan/approve", {
        method: "POST",
        body: "{}",
        headers: { "x-approval-credential": "approve-token-bbbb" },
      }),
      params(["incidents", "INC-1", "plan", "approve"]),
    );
    const [, init] = fetchMock.mock.calls[0];
    expect((init.headers as Record<string, string>).Authorization).toBe(
      "Bearer approve-token-bbbb",
    );
  });

  it("does not retry with the read token when the approval credential is refused", async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ detail: "this credential may not approve" }), {
        status: 403,
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const response = await POST(
      request("/api/triage/incidents/INC-1/plan/approve", {
        method: "POST",
        body: "{}",
        headers: { "x-approval-credential": "read-token-aaaa" },
      }),
      params(["incidents", "INC-1", "plan", "approve"]),
    );
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(response.status).toBe(403);
  });

  it("relays the API's status and body unchanged", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify({ detail: "the approval has already been used" }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );
    const response = await POST(
      request("/api/triage/incidents/INC-1/plan/execute", { method: "POST", body: "{}" }),
      params(["incidents", "INC-1", "plan", "execute"]),
    );
    expect(response.status).toBe(403);
    expect(await response.text()).toContain("already been used");
  });

  it.each([
    ["openapi.json"],
    ["docs"],
    ["incidents/INC-1/plan/approve/../../../metrics"],
    ["audit/checkpoint/../verify"],
  ])("refuses to forward /%s", async (path) => {
    const fetchMock = okFetch();
    const response = await GET(request(`/api/triage/${path}`), params(path.split("/")));
    expect(response.status).toBe(404);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses a POST to a path that is only readable", async () => {
    const fetchMock = okFetch();
    const response = await POST(
      request("/api/triage/metrics", { method: "POST", body: "{}" }),
      params(["metrics"]),
    );
    expect(response.status).toBe(404);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses everything without a session", async () => {
    jar.store.clear();
    const fetchMock = okFetch();
    const response = await GET(request("/api/triage/incidents"), params(["incidents"]));
    expect(response.status).toBe(401);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("says nothing changed when the API cannot be reached", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("ECONNREFUSED")));
    const response = await POST(
      request("/api/triage/incidents/INC-1/plan/execute", { method: "POST", body: "{}" }),
      params(["incidents", "INC-1", "plan", "execute"]),
    );
    expect(response.status).toBe(503);
    expect(await response.text()).toContain("Nothing was changed");
  });
});
