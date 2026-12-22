import type { Decision, PlanStatus, Severity } from "@/lib/types";

/**
 * Severity, decision and plan status.
 *
 * Severity is never carried by colour alone: each level has a distinct glyph,
 * the word itself, and a border weight. Read in greyscale, by a screen
 * reader, or by someone who cannot tell the red from the amber, all three
 * still say which is worse.
 */

const SEVERITY: Record<Severity, { glyph: string; label: string; classes: string }> = {
  critical: {
    glyph: "▲▲",
    label: "critical",
    classes: "border-signal-critical text-signal-critical bg-signal-critical/10 font-bold",
  },
  high: {
    glyph: "▲",
    label: "high",
    classes: "border-signal-high text-signal-high bg-signal-high/10 font-semibold",
  },
  medium: {
    glyph: "●",
    label: "medium",
    classes: "border-signal-medium text-signal-medium bg-signal-medium/10",
  },
  low: { glyph: "▼", label: "low", classes: "border-signal-low text-signal-low bg-signal-low/10" },
  info: { glyph: "·", label: "info", classes: "border-ink-600 text-ink-300 bg-ink-800" },
};

export function SeverityBadge({ severity }: { severity: Severity | null | undefined }) {
  if (!severity || !(severity in SEVERITY)) {
    return (
      <span
        className="inline-flex items-center gap-1.5 rounded border border-dashed border-ink-600 px-2 py-0.5 text-xs text-ink-400"
        aria-label="not triaged"
      >
        <span aria-hidden="true">?</span>
        not triaged
      </span>
    );
  }
  const spec = SEVERITY[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs uppercase tracking-wide ${spec.classes}`}
      aria-label={`severity ${spec.label}`}
      data-severity={severity}
    >
      <span aria-hidden="true" className="font-mono leading-none">
        {spec.glyph}
      </span>
      {spec.label}
    </span>
  );
}

const DECISION: Record<Decision, { label: string; classes: string; hint: string }> = {
  needs_action: {
    label: "needs action",
    classes: "border-signal-critical/50 text-signal-critical",
    hint: "containment is proposed for this incident",
  },
  auto_close: {
    label: "auto closed",
    classes: "border-signal-low/50 text-signal-low",
    hint: "judged benign; nothing to contain",
  },
  needs_human: {
    label: "needs human",
    classes: "border-signal-info/50 text-signal-info",
    hint: "the system would not judge this; an analyst decides",
  },
};

export function DecisionBadge({ decision }: { decision: Decision | null | undefined }) {
  if (!decision || !(decision in DECISION)) {
    return <span className="text-xs text-ink-500">awaiting triage</span>;
  }
  const spec = DECISION[decision];
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs ${spec.classes}`}
      title={spec.hint}
      data-decision={decision}
    >
      {spec.label}
    </span>
  );
}

const PLAN: Record<PlanStatus, string> = {
  proposed: "border-ink-600 text-ink-200",
  invalid: "border-signal-critical/50 text-signal-critical",
  awaiting_approval: "border-signal-medium/50 text-signal-medium",
  approved: "border-signal-info/50 text-signal-info",
  rejected: "border-ink-600 text-ink-400",
  executed: "border-signal-low/50 text-signal-low",
  failed: "border-signal-critical/50 text-signal-critical",
  expired: "border-ink-600 text-ink-400",
};

export function PlanStatusBadge({ status }: { status: PlanStatus | null | undefined }) {
  if (!status) {
    return <span className="text-xs text-ink-500">no plan</span>;
  }
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-xs ${PLAN[status] ?? "border-ink-600"}`}
      data-plan-status={status}
    >
      {status.replace(/_/g, " ")}
    </span>
  );
}

/** A plain flag with a reason, used for "enrichment incomplete" and friends. */
export function WarnBadge({ children, title }: { children: React.ReactNode; title?: string }) {
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded border border-signal-medium/50 bg-signal-medium/10 px-2 py-0.5 text-xs text-signal-medium"
      title={title}
    >
      <span aria-hidden="true">!</span>
      {children}
    </span>
  );
}
