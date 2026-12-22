import { NextResponse } from "next/server";
import { cookies } from "next/headers";

import { SESSION_COOKIE, apiBase, cookieOptions } from "@/lib/session";

/**
 * Sign in.
 *
 * The token arrives once, in a POST body, and leaves in an httpOnly cookie.
 * It is checked against the API before the cookie is set, so a wrong token is
 * a failed login rather than a console that looks signed in and then 401s on
 * every screen.
 *
 * The token is never echoed back, never logged, and never sent to the
 * browser in a readable form.
 */
export async function POST(request: Request): Promise<NextResponse> {
  let token = "";
  try {
    const body = (await request.json()) as { token?: unknown };
    token = typeof body.token === "string" ? body.token.trim() : "";
  } catch {
    return NextResponse.json({ error: "send {\"token\": \"...\"}" }, { status: 400 });
  }
  if (!token) {
    return NextResponse.json({ error: "an analyst token is required" }, { status: 400 });
  }

  let upstream: Response;
  try {
    upstream = await fetch(`${apiBase()}/incidents?limit=1`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });
  } catch {
    return NextResponse.json(
      {
        error:
          "the triage API could not be reached. The console cannot sign you in " +
          "without it; check that the API is running.",
      },
      { status: 503 },
    );
  }

  if (upstream.status === 401 || upstream.status === 403) {
    return NextResponse.json({ error: "that token was refused" }, { status: 401 });
  }
  if (!upstream.ok) {
    return NextResponse.json(
      { error: `the triage API answered ${upstream.status}` },
      { status: 502 },
    );
  }

  const jar = await cookies();
  jar.set(SESSION_COOKIE, token, cookieOptions());
  return NextResponse.json({ ok: true });
}

/** Sign out: drop the cookie. */
export async function DELETE(): Promise<NextResponse> {
  const jar = await cookies();
  jar.delete(SESSION_COOKIE);
  return NextResponse.json({ ok: true });
}

/** Whether this browser holds a session, without revealing the token. */
export async function GET(): Promise<NextResponse> {
  const jar = await cookies();
  return NextResponse.json({ signedIn: Boolean(jar.get(SESSION_COOKIE)?.value) });
}
