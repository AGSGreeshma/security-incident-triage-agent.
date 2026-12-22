/**
 * The analyst's session.
 *
 * The token lives in one place only: an httpOnly, SameSite=Strict cookie that
 * the browser cannot read. Every call to the API goes through this console's
 * own route handlers, which attach the token server-side. So no page, and no
 * script running in a page, ever holds a credential - which is the point of
 * the rule, not a detail of how it is met.
 *
 * The console holds no service or executor credential at all. The one it does
 * hold is the analyst's read credential; approving containment needs a
 * separate credential that the analyst types into the confirm step and that
 * is never stored anywhere.
 */

export const SESSION_COOKIE = "triage_analyst";

/** Minutes a session lasts before the analyst signs in again. */
export const SESSION_MAX_AGE_SECONDS = 60 * 60 * 8;

export const APPROVAL_HEADER = "x-approval-credential";

export function apiBase(): string {
  return process.env.TRIAGE_API_URL ?? "http://127.0.0.1:8080";
}

export function cookieOptions(): {
  httpOnly: true;
  sameSite: "strict";
  path: string;
  secure: boolean;
  maxAge: number;
} {
  return {
    httpOnly: true,
    sameSite: "strict",
    path: "/",
    // Served over http on a workstation in development; the flag follows the
    // deployment rather than being hard-coded to one of them.
    secure: process.env.NODE_ENV === "production",
    maxAge: SESSION_MAX_AGE_SECONDS,
  };
}
