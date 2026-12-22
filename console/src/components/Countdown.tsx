"use client";

import { useEffect, useState } from "react";

import { countdown, secondsUntil } from "@/lib/format";

/**
 * How long an approval has left.
 *
 * The countdown is a convenience, not a control: the server rejects an
 * expired approval whatever this says. When it reaches zero the component
 * says "expired" rather than vanishing, because an analyst who watched it run
 * out needs to see why the Execute button stopped working.
 */
export function Countdown({
  expiresAt,
  onExpiry,
}: {
  expiresAt: string;
  onExpiry?: () => void;
}) {
  const [left, setLeft] = useState(() => secondsUntil(expiresAt));

  useEffect(() => {
    setLeft(secondsUntil(expiresAt));
    const timer = window.setInterval(() => {
      const next = secondsUntil(expiresAt);
      setLeft(next);
      if (next === 0) {
        window.clearInterval(timer);
        onExpiry?.();
      }
    }, 1000);
    return () => window.clearInterval(timer);
  }, [expiresAt, onExpiry]);

  if (left === 0) {
    return (
      <span className="font-mono text-xs text-signal-critical" data-testid="countdown">
        expired
      </span>
    );
  }
  return (
    <span
      className={`font-mono text-xs ${left < 120 ? "text-signal-medium" : "text-ink-300"}`}
      data-testid="countdown"
      aria-label={`approval expires in ${countdown(left)}`}
    >
      {countdown(left)} left
    </span>
  );
}
