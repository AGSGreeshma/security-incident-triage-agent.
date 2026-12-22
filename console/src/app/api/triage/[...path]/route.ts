import { NextResponse } from "next/server";
import { cookies } from "next/headers";

import { APPROVAL_HEADER, SESSION_COOKIE, apiBase } from "@/lib/session";

/**
 * The only way the console talks to the API.
 *
 * Two things this handler does, and nothing else:
 *
 * 1. It attaches a credential the browser never sees. The session cookie
 *    holds the analyst's read token; a state-changing call carries a separate
 *    approval credential in a header, used for that one request and stored
 *    nowhere.
 * 2. It relays the API's answer, status code included. It never decides
 *    anything. A 403 from the approval gate reaches the screen as a 403 with
 *    the server's own words, because the server is where that rule lives.
 *
 * The path is matched against an allow-list rather than forwarded: a console
 * that proxies any path its scripts name is an open relay into the API with
 * the analyst's credential attached.
 */

const ID = "[A-Za-z0-9:._@-]{1,128}";

const ALLOWED: { method: "GET" | "POST"; pattern: RegExp }[] = [
  { method: "GET", pattern: new RegExp(`^healthz$`) },
  { method: "GET", pattern: new RegExp(`^incidents$`) },
  { method: "GET", pattern: new RegExp(`^incidents/${ID}$`) },
  { method: "GET", pattern: new RegExp(`^incidents/${ID}/evidence$`) },
  { method: "GET", pattern: new RegExp(`^alerts/${ID}$`) },
  { method: "GET", pattern: new RegExp(`^audit$`) },
  { method: "GET", pattern: new RegExp(`^audit/verify$`) },
  { method: "GET", pattern: new RegExp(`^metrics$`) },
  { method: "POST", pattern: new RegExp(`^incidents/${ID}/plan$`) },
  { method: "POST", pattern: new RegExp(`^incidents/${ID}/plan/approve$`) },
  { method: "POST", pattern: new RegExp(`^incidents/${ID}/plan/reject$`) },
  { method: "POST", pattern: new RegExp(`^incidents/${ID}/plan/execute$`) },
  { method: "POST", pattern: new RegExp(`^audit/checkpoint$`) },
];

function allowed(method: "GET" | "POST", path: string): boolean {
  return ALLOWED.some((rule) => rule.method === method && rule.pattern.test(path));
}

async function forward(
  request: Request,
  params: Promise<{ path: string[] }>,
  method: "GET" | "POST",
): Promise<NextResponse> {
  const { path } = await params;
  const joined = path.join("/");
  if (!allowed(method, joined)) {
    return NextResponse.json(
      { detail: `the console does not call ${method} /${joined}` },
      { status: 404 },
    );
  }

  const jar = await cookies();
  const session = jar.get(SESSION_COOKIE)?.value;
  if (!session) {
    return NextResponse.json({ detail: "your session has ended; sign in again" }, { status: 401 });
  }

  // A state-changing call may carry its own credential. When it does, that
  // credential is the one used - the read token must not be able to approve,
  // and the console must not quietly retry with it if the analyst's is
  // refused.
  const approval = request.headers.get(APPROVAL_HEADER)?.trim();
  const bearer = approval || session;

  const incoming = new URL(request.url);
  const target = new URL(`${apiBase()}/${joined}`);
  incoming.searchParams.forEach((value, key) => target.searchParams.set(key, value));

  const init: RequestInit = {
    method,
    headers: {
      Authorization: `Bearer ${bearer}`,
      "Content-Type": "application/json",
    },
    cache: "no-store",
  };
  if (method === "POST") {
    const text = await request.text();
    init.body = text || "{}";
  }

  let upstream: Response;
  try {
    upstream = await fetch(target, init);
  } catch (error) {
    return NextResponse.json(
      {
        detail:
          "the triage API could not be reached. Nothing was changed. " +
          `(${error instanceof Error ? error.name : "network error"})`,
        unreachable: true,
      },
      { status: 503 },
    );
  }

  const body = await upstream.text();
  return new NextResponse(body, {
    status: upstream.status,
    headers: { "Content-Type": upstream.headers.get("Content-Type") ?? "application/json" },
  });
}

export async function GET(
  request: Request,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  return forward(request, context.params, "GET");
}

export async function POST(
  request: Request,
  context: { params: Promise<{ path: string[] }> },
): Promise<NextResponse> {
  return forward(request, context.params, "POST");
}
