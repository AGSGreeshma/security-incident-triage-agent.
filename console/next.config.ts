import type { NextConfig } from "next";

const config: NextConfig = {
  reactStrictMode: true,
  // A self-contained server for the container image.
  output: "standalone",
  // The console holds a session cookie and talks to the API only through its
  // own route handlers, so nothing here needs a rewrite to the backend.
  async headers() {
    return [
      {
        // Everything the analyst sees. Next's own routes are excluded: in
        // development the headers were applied to the hot-reload websocket
        // upgrade too, which broke it, and a page that never hydrates looks
        // like a dead form rather than a blocked request.
        source: "/((?!_next/).*)",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "no-referrer" },
          {
            key: "Content-Security-Policy",
            // Nothing is loaded from another origin and nothing is framed.
            // 'unsafe-inline' for script is Next's requirement, not a choice:
            // the App Router inlines its own bootstrap, and a nonce-based
            // policy needs middleware that opts every page out of static
            // rendering. So this header is not what stops injected markup -
            // rendering untrusted text as text is. See DECISIONS.md.
            value: [
              "default-src 'self'",
              // 'unsafe-eval' in development only: the dev server's hot
              // reloading evaluates modules, and without it the page loads
              // but never hydrates - which looks like a dead form, not a
              // blocked script. Production gets neither.
              process.env.NODE_ENV === "production"
                ? "script-src 'self' 'unsafe-inline'"
                : "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
              "style-src 'self' 'unsafe-inline'",
              "img-src 'self' data:",
              // ws: in development for the hot-reload socket. Chrome does
              // not treat a websocket to the same origin as 'self'.
              process.env.NODE_ENV === "production"
                ? "connect-src 'self'"
                : "connect-src 'self' ws: wss:",
              "frame-ancestors 'none'",
              "base-uri 'none'",
              "form-action 'self'",
            ].join("; "),
          },
        ],
      },
    ];
  },
};

export default config;
