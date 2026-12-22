import type { ApiFailure } from "@/lib/api";
import { PlainText } from "@/components/PlainText";

/**
 * Failure states, shown rather than hidden.
 *
 * The rule for this console is: no blank screens and no raw stack traces. A
 * refusal from the server is the server's sentence, quoted; a gateway that
 * cannot be reached says so and says that nothing changed.
 */

export function Banner({
  tone = "info",
  heading,
  children,
  testId,
}: {
  tone?: "info" | "warn" | "bad" | "good";
  heading: string;
  children?: React.ReactNode;
  testId?: string;
}) {
  const classes = {
    info: "border-signal-info/40 bg-signal-info/10 text-signal-info",
    warn: "border-signal-medium/50 bg-signal-medium/10 text-signal-medium",
    bad: "border-signal-critical/50 bg-signal-critical/10 text-signal-critical",
    good: "border-signal-low/50 bg-signal-low/10 text-signal-low",
  }[tone];
  const glyph = { info: "i", warn: "!", bad: "x", good: "ok" }[tone];
  return (
    <div
      className={`rounded-md border px-3 py-2 text-sm ${classes}`}
      role="status"
      data-testid={testId}
    >
      <p className="font-semibold">
        <span aria-hidden="true" className="mr-2 font-mono">
          [{glyph}]
        </span>
        {heading}
      </p>
      {children ? <div className="mt-1 text-ink-200">{children}</div> : null}
    </div>
  );
}

/** A server refusal. The words are the server's; the console adds no verdict. */
export function Refusal({ failure }: { failure: ApiFailure }) {
  const heading = failure.unreachable
    ? "the triage API could not be reached"
    : failure.status === 401
      ? "your session was refused"
      : failure.status === 403
        ? "the server refused this action"
        : failure.status === 409
          ? "the server would not accept this"
          : `the server answered ${failure.status}`;
  return (
    <Banner
      tone={failure.unreachable ? "warn" : "bad"}
      heading={heading}
      testId="refusal"
    >
      <PlainTextDetail detail={failure.detail} />
      {failure.status === 403 ? (
        <p className="mt-2 text-xs text-ink-400">
          Authorization is decided by the server, not by this console. Nothing was
          changed.
        </p>
      ) : null}
    </Banner>
  );
}

function PlainTextDetail({ detail }: { detail: string }) {
  return <PlainText value={detail} className="block whitespace-pre-wrap break-words" />;
}

/** An empty list, explained. */
export function Empty({ children }: { children: React.ReactNode }) {
  return (
    <div className="rounded-md border border-dashed border-ink-700 px-4 py-8 text-center text-sm text-ink-400">
      {children}
    </div>
  );
}

/** A loading state that says what it is waiting for. */
export function Loading({ what }: { what: string }) {
  return (
    <div
      className="rounded-md border border-ink-800 bg-ink-900 px-4 py-6 text-center text-sm text-ink-400"
      role="status"
      aria-live="polite"
    >
      loading {what}...
    </div>
  );
}
