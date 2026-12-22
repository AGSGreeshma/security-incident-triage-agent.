"use client";

import Link from "next/link";
import { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";

import { Banner, Empty, Loading, Refusal } from "@/components/Notices";
import { PlainRecord, PlainText } from "@/components/PlainText";
import { api, type ApiFailure } from "@/lib/api";
import { clockTime, shortHash } from "@/lib/format";
import type { AuditEntryView, VerifyResult } from "@/lib/types";

const PAGE = 25;

/**
 * The chain, and the button that checks it.
 *
 * Verify is the screen's point. It reports the server's verdict in one word -
 * INTACT or TAMPERED - and, when the chain is broken, the first entry that
 * does not add up. The console computes nothing itself: the hash walk belongs
 * where the entries are.
 */
function AuditViewer() {
  const params = useSearchParams();
  const incidentFromUrl = params.get("incident") ?? "";

  const [entries, setEntries] = useState<AuditEntryView[] | null>(null);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [incident, setIncident] = useState(incidentFromUrl);
  const [failure, setFailure] = useState<ApiFailure | null>(null);
  const [verification, setVerification] = useState<VerifyResult | null>(null);
  const [verifyFailure, setVerifyFailure] = useState<ApiFailure | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [expanded, setExpanded] = useState<number | null>(null);

  const load = useCallback(async () => {
    const result = await api.audit({
      limit: PAGE,
      offset,
      incident_id: incident || undefined,
    });
    if (!result.ok) {
      setFailure(result);
      return;
    }
    setFailure(null);
    const data = result.data as { count: number; entries: AuditEntryView[] };
    setEntries(data.entries ?? []);
    setTotal(data.count ?? 0);
  }, [offset, incident]);

  useEffect(() => {
    void load();
  }, [load]);

  async function verify() {
    setVerifying(true);
    setVerifyFailure(null);
    const result = await api.verify();
    setVerifying(false);
    if (!result.ok) {
      setVerifyFailure(result);
      setVerification(null);
      return;
    }
    setVerification(result.data as VerifyResult);
  }

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-ink-100">Audit chain</h1>
          <p className="text-sm text-ink-400">
            Append-only. Each entry commits to the hash of the one before it.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() => void verify()}
          disabled={verifying}
          data-testid="verify"
        >
          {verifying ? "verifying..." : "Verify chain"}
        </button>
      </header>

      {verifyFailure ? <Refusal failure={verifyFailure} /> : null}

      {verification ? (
        verification.ok ? (
          <Banner tone="good" heading="INTACT">
            <p data-testid="verify-result">
              {verification.entries_checked} entries checked, head{" "}
              <span className="hash">{shortHash(verification.head_hash, 24)}</span>
              {verification.checkpoint ? ", compared against the stored checkpoint" : ""}.
            </p>
            {!verification.checkpoint ? (
              <p className="mt-1 text-xs text-ink-400">
                No checkpoint is stored, so a chain whose tail was cut would still verify.
                Export one with the audit CLI.
              </p>
            ) : null}
          </Banner>
        ) : (
          <Banner tone="bad" heading="TAMPERED">
            <p data-testid="verify-result">
              <PlainText value={verification.reason} />
            </p>
            <PlainText value={verification.detail} className="mt-1 block text-sm" />
            {verification.first_bad_seq !== null ? (
              <p className="mt-2 text-sm">
                First broken entry: <span className="font-mono">seq {verification.first_bad_seq}</span>
                {verification.first_bad_hash ? (
                  <>
                    {" "}
                    (<span className="hash">{shortHash(verification.first_bad_hash, 24)}</span>)
                  </>
                ) : null}
              </p>
            ) : null}
          </Banner>
        )
      ) : null}

      <div className="flex flex-wrap items-end gap-3 rounded-md border border-ink-800 bg-ink-900 px-4 py-3">
        <label className="block">
          <span className="label">filter by incident</span>
          <input
            className="field mt-1 w-72 font-mono text-xs"
            value={incident}
            placeholder="INC-..."
            onChange={(event) => {
              setOffset(0);
              setIncident(event.target.value.trim());
            }}
            data-testid="audit-filter"
          />
        </label>
        {incident ? (
          <button
            type="button"
            className="btn btn-quiet py-1.5"
            onClick={() => {
              setIncident("");
              setOffset(0);
            }}
          >
            Clear
          </button>
        ) : null}
        <p className="ml-auto text-xs text-ink-500">
          {total} entries in the log · showing {entries?.length ?? 0} from {offset}
        </p>
      </div>

      {failure ? <Refusal failure={failure} /> : null}
      {entries === null && !failure ? <Loading what="the chain" /> : null}
      {entries !== null && entries.length === 0 ? (
        <Empty>
          {incident
            ? "No audit entry mentions that incident."
            : "The audit log is empty. A new system is not a tampered one."}
        </Empty>
      ) : null}

      {entries && entries.length > 0 ? (
        <div className="panel overflow-hidden">
          <table className="w-full border-collapse">
            <caption className="sr-only">Audit entries, oldest first</caption>
            <thead>
              <tr className="border-b border-ink-700 bg-ink-850 text-left">
                <th className="cell label">seq</th>
                <th className="cell label">time</th>
                <th className="cell label">event</th>
                <th className="cell label">actor</th>
                <th className="cell label">incident</th>
                <th className="cell label">hash</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr
                  key={entry.seq}
                  className="cursor-pointer border-b border-ink-800 last:border-0 hover:bg-ink-850/60"
                  onClick={() => setExpanded(expanded === entry.seq ? null : entry.seq)}
                  data-testid="audit-row"
                >
                  <td className="cell font-mono text-xs text-ink-300">{entry.seq}</td>
                  <td className="cell font-mono text-xs text-ink-400">{clockTime(entry.ts)}</td>
                  <td className="cell text-sm">
                    <span
                      className={
                        entry.kind.includes("refused") ||
                        entry.kind.includes("denied") ||
                        entry.kind.includes("failed")
                          ? "text-signal-critical"
                          : entry.kind.includes("granted") || entry.kind.includes("completed")
                            ? "text-signal-low"
                            : "text-ink-200"
                      }
                    >
                      <PlainText value={entry.kind} />
                    </span>
                  </td>
                  <td className="cell font-mono text-xs text-ink-300">
                    <PlainText value={entry.actor} />
                  </td>
                  <td className="cell font-mono text-xs">
                    {entry.incident_id ? (
                      <Link
                        href={`/incidents/${encodeURIComponent(entry.incident_id)}`}
                        className="text-signal-info hover:underline"
                        onClick={(event) => event.stopPropagation()}
                      >
                        <PlainText value={entry.incident_id} />
                      </Link>
                    ) : (
                      <span className="text-ink-500">-</span>
                    )}
                  </td>
                  <td className="cell hash">{shortHash(entry.hash, 16)}</td>
                </tr>
              ))}
            </tbody>
          </table>

          {expanded !== null ? (
            <div className="border-t border-ink-700 bg-ink-950/70 p-4">
              {entries
                .filter((entry) => entry.seq === expanded)
                .map((entry) => (
                  <div key={entry.seq} className="space-y-2" data-testid="audit-detail">
                    <p className="label">entry {entry.seq} payload</p>
                    <PlainRecord record={entry.payload} />
                    <dl className="grid grid-cols-[7rem_1fr] gap-x-4 text-xs">
                      <dt className="label">payload hash</dt>
                      <dd className="hash">{entry.payload_hash}</dd>
                      <dt className="label">prev hash</dt>
                      <dd className="hash">{entry.prev_hash}</dd>
                      <dt className="label">hash</dt>
                      <dd className="hash">{entry.hash}</dd>
                    </dl>
                  </div>
                ))}
            </div>
          ) : null}
        </div>
      ) : null}

      <div className="flex items-center justify-between">
        <button
          type="button"
          className="btn btn-quiet"
          disabled={offset === 0}
          onClick={() => setOffset(Math.max(0, offset - PAGE))}
        >
          &larr; earlier
        </button>
        <span className="text-xs text-ink-500">page {Math.floor(offset / PAGE) + 1}</span>
        <button
          type="button"
          className="btn btn-quiet"
          disabled={(entries?.length ?? 0) < PAGE}
          onClick={() => setOffset(offset + PAGE)}
          data-testid="audit-next"
        >
          later &rarr;
        </button>
      </div>
    </div>
  );
}

export default function AuditPage() {
  return (
    <Suspense fallback={<Loading what="the chain" />}>
      <AuditViewer />
    </Suspense>
  );
}
