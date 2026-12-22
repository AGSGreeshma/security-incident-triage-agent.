"use client";

import { useEffect, useState } from "react";

import { SeverityBadge } from "@/components/Badges";
import { Banner } from "@/components/Notices";
import { PlainRecord, PlainText } from "@/components/PlainText";
import { api } from "@/lib/api";
import { clockTime } from "@/lib/format";
import type { AlertView, TimelineEvent } from "@/lib/types";

/**
 * The incident's story, one alert a row.
 *
 * Every row links to the alert behind it: an analyst reading a timeline
 * should never have to take the timeline's word for what an alert said. The
 * alert opens in place, below the row, so the reading position is kept.
 *
 * Alert text is untrusted and is rendered through PlainText. The raw source
 * event is not available here at all - the API does not return it.
 */
export function Timeline({ events }: { events: TimelineEvent[] }) {
  const [openFor, setOpenFor] = useState<string | null>(null);

  if (events.length === 0) {
    return <p className="p-4 text-sm text-ink-500">this incident has no timeline</p>;
  }

  return (
    <ol className="divide-y divide-ink-800">
      {events.map((event) => (
        <li key={`${event.ordinal}-${event.alert_id}`} data-testid="timeline-row">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-2">
            <span className="w-10 shrink-0 font-mono text-xs text-ink-500">
              {String(event.ordinal).padStart(2, "0")}
            </span>
            <span className="w-44 shrink-0 font-mono text-xs text-ink-300">
              {clockTime(event.ts)}
              {event.order_ambiguous ? (
                <span title="another event shares this second; the order is a tie-break">
                  {" "}
                  ~
                </span>
              ) : null}
            </span>
            <SeverityBadge severity={event.severity} />
            <span className="text-sm text-ink-100">
              <PlainText value={event.rule} />
            </span>
            <span className="text-xs text-ink-400">
              <PlainText value={event.source} />
              {event.host ? (
                <>
                  {" · host "}
                  <PlainText value={event.host} />
                </>
              ) : null}
              {event.user ? (
                <>
                  {" · user "}
                  <PlainText value={event.user} />
                </>
              ) : null}
              {event.dst_ip ? (
                <>
                  {" · to "}
                  <PlainText value={event.dst_ip} />
                </>
              ) : null}
            </span>
            <button
              type="button"
              className="ml-auto rounded border border-ink-700 px-2 py-0.5 font-mono text-xs text-signal-info hover:bg-ink-800"
              aria-expanded={openFor === event.alert_id}
              onClick={() => setOpenFor(openFor === event.alert_id ? null : event.alert_id)}
              data-testid="timeline-alert-link"
            >
              {event.alert_id}
            </button>
          </div>
          {openFor === event.alert_id ? (
            <div className="border-t border-ink-800 bg-ink-950/60 px-4 py-3">
              <AlertCard alertId={event.alert_id} />
            </div>
          ) : null}
        </li>
      ))}
    </ol>
  );
}

export function AlertCard({
  alertId,
  preloaded = null,
}: {
  alertId: string;
  /** The alert, when the caller already has it (the evidence panel does). */
  preloaded?: AlertView | null;
}) {
  const [alert, setAlert] = useState<AlertView | null>(preloaded);
  const [error, setError] = useState<string>("");

  useEffect(() => {
    if (preloaded) {
      setAlert(preloaded);
      setError("");
      return undefined;
    }
    let live = true;
    setAlert(null);
    setError("");
    void (async () => {
      const result = await api.alert(alertId);
      if (!live) return;
      if (!result.ok) {
        setError(result.detail);
        return;
      }
      setAlert((result.data as { alert: AlertView }).alert);
    })();
    return () => {
      live = false;
    };
  }, [alertId, preloaded]);

  if (error) {
    return (
      <Banner tone="warn" heading="this alert could not be loaded">
        <PlainText value={error} />
      </Banner>
    );
  }
  if (!alert) {
    return <p className="text-sm text-ink-400">loading alert...</p>;
  }

  return (
    <div className="space-y-2" data-testid="alert-card">
      <p className="label">alert {alert.id}</p>
      <PlainRecord
        record={{
          ts: clockTime(alert.ts),
          source: alert.source,
          rule: alert.rule,
          rule_id: alert.rule_id ?? "",
          severity: alert.severity,
          message: alert.message,
          host: alert.host ?? "",
          user: alert.user ?? "",
          src_ip: alert.src_ip ?? "",
          dst_ip: alert.dst_ip ?? "",
          domain: alert.domain ?? "",
          mitre_techniques: alert.mitre_techniques.join(", "),
        }}
      />
      <p className="text-xs text-ink-500">
        Alert fields are untrusted data from a sensor and are shown as plain text. The
        original source event is not returned by the API.
      </p>
    </div>
  );
}
