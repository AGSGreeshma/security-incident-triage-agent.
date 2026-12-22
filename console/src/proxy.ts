import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

import { SESSION_COOKIE } from "@/lib/session";

/**
 * No session, no screens.
 *
 * Next 16 calls this file "proxy"; it is the same request hook that used to
 * be called middleware.
 *
 * This is convenience, not authorization: every screen's data comes from the
 * API, which checks the credential itself. A redirect here only saves an
 * analyst from looking at an empty console and wondering why.
 */
export function proxy(request: NextRequest): NextResponse {
  const signedIn = Boolean(request.cookies.get(SESSION_COOKIE)?.value);
  const { pathname, search } = request.nextUrl;

  if (!signedIn && pathname !== "/login") {
    const url = request.nextUrl.clone();
    url.pathname = "/login";
    url.search = pathname === "/" ? "" : `?next=${encodeURIComponent(pathname + search)}`;
    return NextResponse.redirect(url);
  }
  if (signedIn && pathname === "/login") {
    const url = request.nextUrl.clone();
    url.pathname = "/queue";
    url.search = "";
    return NextResponse.redirect(url);
  }
  return NextResponse.next();
}

export const config = {
  // Screens only. Next's own routes are left alone: redirecting
  // /_next/hmr to the login page broke the development server's websocket
  // handshake, and the page then loaded but never became interactive.
  matcher: ["/((?!api/|_next/|favicon.ico).*)"],
};
