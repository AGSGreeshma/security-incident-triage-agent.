"use client";

import { useEffect, useRef, useState } from "react";

import { PlainText } from "@/components/PlainText";

/**
 * The confirm step in front of every state-changing button.
 *
 * It exists to make one thing impossible: approving or running something
 * other than what is on screen. So it shows the plan hash in full - not
 * truncated, because a truncated hash is a hash you cannot check - and every
 * target the action would touch, and it asks for the credential that
 * authorises the change.
 *
 * The credential is held in this component's state for the length of the
 * dialog and dropped when it closes. It is never written to a cookie, to
 * localStorage, or to a URL.
 */

export interface ConfirmTarget {
  tool: string;
  target: string;
  reversibility: string;
  needsSenior: boolean;
}

export function ConfirmAction({
  label,
  title,
  verb,
  planHash,
  targets,
  tone = "primary",
  disabled = false,
  needsSenior = false,
  requireReason = false,
  credentialLabel = "approval credential",
  credentialHint,
  busy = false,
  onConfirm,
}: {
  label: string;
  title: string;
  verb: string;
  planHash: string;
  targets: ConfirmTarget[];
  tone?: "primary" | "danger" | "quiet";
  disabled?: boolean;
  needsSenior?: boolean;
  requireReason?: boolean;
  credentialLabel?: string;
  credentialHint?: string;
  busy?: boolean;
  onConfirm: (input: { credential: string; reason: string }) => void | Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [credential, setCredential] = useState("");
  const [reason, setReason] = useState("");
  const firstField = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) firstField.current?.focus();
  }, [open]);

  useEffect(() => {
    if (!open) {
      // The credential does not outlive the dialog.
      setCredential("");
      setReason("");
    }
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  const toneClass =
    tone === "danger" ? "btn-danger" : tone === "quiet" ? "btn-quiet" : "btn-primary";
  const ready = credential.trim().length > 0 && (!requireReason || reason.trim().length > 0);

  return (
    <>
      <button
        type="button"
        className={`btn ${toneClass}`}
        disabled={disabled || busy}
        onClick={() => setOpen(true)}
        data-testid={`open-${verb}`}
      >
        {busy ? `${label}...` : label}
      </button>

      {open ? (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-ink-950/80 p-6"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) setOpen(false);
          }}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="confirm-title"
            className="panel mt-12 w-full max-w-2xl"
          >
            <div className="panel-head">
              <h2 id="confirm-title" className="text-base font-semibold text-ink-100">
                {title}
              </h2>
              <span className="label">confirm</span>
            </div>

            <div className="space-y-4 p-4">
              <div>
                <p className="label mb-1">plan hash</p>
                <p className="hash rounded border border-ink-700 bg-ink-950 p-2" data-testid="confirm-plan-hash">
                  {planHash}
                </p>
                <p className="mt-1 text-xs text-ink-400">
                  The server binds this approval to this hash. If the plan changes, the
                  approval stops matching and execution is refused.
                </p>
              </div>

              <div>
                <p className="label mb-1">
                  {targets.length} target{targets.length === 1 ? "" : "s"}
                </p>
                <ul className="divide-y divide-ink-800 rounded border border-ink-700">
                  {targets.map((target) => (
                    <li
                      key={`${target.tool}:${target.target}`}
                      className="flex flex-wrap items-baseline justify-between gap-2 px-3 py-2 text-sm"
                      data-testid="confirm-target"
                    >
                      <span className="font-mono text-ink-100">
                        <PlainText value={target.tool} />{" "}
                        <span className="text-ink-400">&rarr;</span>{" "}
                        <PlainText value={target.target} />
                      </span>
                      <span className="text-xs text-ink-400">
                        <PlainText value={target.reversibility.replace(/_/g, " ")} />
                        {target.needsSenior ? " · senior approval" : ""}
                      </span>
                    </li>
                  ))}
                  {targets.length === 0 ? (
                    <li className="px-3 py-2 text-sm text-ink-500">no targets</li>
                  ) : null}
                </ul>
              </div>

              {needsSenior ? (
                <p className="rounded border border-signal-medium/50 bg-signal-medium/10 p-2 text-sm text-signal-medium">
                  This plan touches a protected asset, so it needs a senior credential. A
                  standard approval credential will be refused by the server.
                </p>
              ) : null}

              {requireReason ? (
                <label className="block">
                  <span className="label">reason (required)</span>
                  <textarea
                    className="field mt-1 h-20"
                    value={reason}
                    onChange={(event) => setReason(event.target.value)}
                    data-testid="confirm-reason"
                    placeholder="why this plan is being rejected"
                  />
                </label>
              ) : null}

              <label className="block">
                <span className="label">{credentialLabel}</span>
                <input
                  ref={firstField}
                  type="password"
                  autoComplete="off"
                  className="field mt-1 font-mono"
                  value={credential}
                  onChange={(event) => setCredential(event.target.value)}
                  data-testid="confirm-credential"
                  placeholder="a credential the console does not store"
                />
                <span className="mt-1 block text-xs text-ink-400">
                  {credentialHint ??
                    "Separate from the credential you signed in with. It is sent once, with this request, and kept nowhere."}
                </span>
              </label>
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-ink-700 px-4 py-3">
              <button type="button" className="btn btn-quiet" onClick={() => setOpen(false)}>
                Cancel
              </button>
              <button
                type="button"
                className={`btn ${toneClass}`}
                disabled={!ready || busy}
                data-testid={`confirm-${verb}`}
                onClick={async () => {
                  await onConfirm({ credential: credential.trim(), reason: reason.trim() });
                  setOpen(false);
                }}
              >
                {busy ? "working..." : label}
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
