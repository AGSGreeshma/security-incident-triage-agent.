"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";

import { Banner } from "@/components/Notices";
import { PlainText } from "@/components/PlainText";

/**
 * Sign in with an analyst token.
 *
 * The token is posted once and comes back as an httpOnly cookie. It is never
 * put in localStorage, never kept in a React state that outlives this
 * submit, and never appears in a URL.
 */
function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  const next = params.get("next") ?? "/queue";
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const response = await fetch("/api/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: token.trim() }),
      });
      const body = (await response.json().catch(() => ({}))) as { error?: string };
      if (!response.ok) {
        setError(body.error ?? `sign-in failed (${response.status})`);
        return;
      }
      setToken("");
      router.replace(next.startsWith("/") ? next : "/queue");
      router.refresh();
    } catch {
      setError("the console could not reach its own server");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="mx-auto mt-24 w-full max-w-md px-6">
      <div className="panel">
        <div className="panel-head">
          <h1 className="text-base font-semibold text-ink-100">Analyst sign-in</h1>
          <span className="label">gamma/triage</span>
        </div>
        <form className="space-y-4 p-4" onSubmit={submit}>
          <label className="block">
            <span className="label">analyst token</span>
            <input
              className="field mt-1 font-mono"
              type="password"
              autoComplete="off"
              autoFocus
              value={token}
              onChange={(event) => setToken(event.target.value)}
              data-testid="token"
              placeholder="the read credential issued to you"
            />
          </label>
          {error ? (
            <Banner tone="bad" heading="sign-in refused">
              <PlainText value={error} />
            </Banner>
          ) : null}
          <button
            type="submit"
            className="btn btn-primary w-full"
            disabled={busy || token.trim().length === 0}
            data-testid="sign-in"
          >
            {busy ? "checking..." : "Sign in"}
          </button>
          <p className="text-xs text-ink-400">
            This credential reads incidents. Approving or running containment needs a
            separate analyst credential, which you will be asked for at the time and which
            this console never stores. The console holds no service or executor
            credential at all.
          </p>
        </form>
      </div>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense fallback={null}>
      <LoginForm />
    </Suspense>
  );
}
