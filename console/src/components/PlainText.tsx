/**
 * Untrusted text, rendered as text.
 *
 * Alert fields, intel labels and model rationale are data from outside the
 * trust boundary. React escapes interpolated strings anyway, so this
 * component is not what makes them safe - it is where the rule is written
 * down, and the thing a reviewer greps for. Every untrusted string in this
 * console goes through here, so "is this field rendered safely?" has one
 * answer instead of forty.
 *
 * There is no prop that renders markup. `dangerouslySetInnerHTML` appears
 * nowhere in this codebase, and a test asserts that.
 */

export function PlainText({
  value,
  className = "",
  fallback = "-",
  title,
}: {
  value: string | null | undefined;
  className?: string;
  fallback?: string;
  title?: string;
}) {
  const text = typeof value === "string" ? value : "";
  if (!text.trim()) {
    return <span className={`text-ink-500 ${className}`}>{fallback}</span>;
  }
  return (
    <span className={className} data-untrusted="true" title={title}>
      {text}
    </span>
  );
}

/** The same, for prose that has its own line breaks. */
export function PlainTextBlock({
  value,
  className = "",
  fallback = "-",
}: {
  value: string | null | undefined;
  className?: string;
  fallback?: string;
}) {
  const text = typeof value === "string" ? value : "";
  if (!text.trim()) {
    return <p className={`text-ink-500 ${className}`}>{fallback}</p>;
  }
  return (
    <p className={`whitespace-pre-wrap break-words ${className}`} data-untrusted="true">
      {text}
    </p>
  );
}

/**
 * A key/value table for a record whose values came from outside: an
 * enrichment record, an alert's fields. Keys are rendered as text too - a
 * vendor that invents a field name does not get to inject one.
 */
export function PlainRecord({
  record,
  className = "",
}: {
  record: Record<string, unknown> | null | undefined;
  className?: string;
}) {
  if (!record || Object.keys(record).length === 0) {
    return <p className="text-sm text-ink-500">nothing recorded</p>;
  }
  return (
    <dl className={`grid grid-cols-[10rem_1fr] gap-x-4 gap-y-1 text-sm ${className}`}>
      {Object.entries(record).map(([key, value]) => (
        <div key={key} className="contents">
          <dt className="truncate font-mono text-xs text-ink-400">
            <PlainText value={key} />
          </dt>
          <dd className="min-w-0">
            <PlainText
              value={
                typeof value === "string"
                  ? value
                  : value === null || value === undefined
                    ? ""
                    : JSON.stringify(value)
              }
              className="break-words"
            />
          </dd>
        </div>
      ))}
    </dl>
  );
}
