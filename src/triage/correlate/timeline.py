"""Timeline construction.

Two guarantees, both load-bearing:

**Nothing but allow-listed fields.** A timeline entry is built from the alert
id, timestamp, source, rule name, severity, host, user, IPs, domain and
technique ids. Nothing else. ``Alert.raw`` is obvious - it is attacker-shaped
by definition. ``Alert.message`` is excluded too, which is less obvious: it is
assembled by the normalizer out of source-provided free text such as Okta's
``displayMessage`` and Sysmon's ``CommandLine``. An attacker who controls a
filename controls that string, and the timeline is read by the triage model in
milestone 4. The brief's allow-list does not include it, so it does not appear.

**Deterministic order.** Sorted by ``(ts, source, alert_id)``. Timestamps alone
do not order events: sources write at different resolutions, so a firewall log
truncated to the second and a Zeek log with microseconds can tie. Where that
happens the entries are flagged ``order_ambiguous`` rather than presented as a
known sequence, because milestone 4 will otherwise read "A then B" as evidence
of causation it cannot support.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from triage.correlate.models import TimelineEvent
from triage.schemas.alert import Alert

#: The only alert fields a timeline entry may read. Asserted by a test, so
#: widening it is a deliberate act rather than a slip.
TIMELINE_ALERT_FIELDS: frozenset[str] = frozenset(
    {
        "id",
        "ts",
        "source",
        "rule",
        "severity",
        "host",
        "user",
        "src_ip",
        "dst_ip",
        "domain",
        "mitre_techniques",
    }
)

#: Never read, however convenient they look.
TIMELINE_FORBIDDEN_ALERT_FIELDS: frozenset[str] = frozenset({"raw", "message", "hashes", "rule_id"})


def _sort_key(alert: Alert) -> tuple[object, ...]:
    """Total order over alerts. Every component is deterministic."""
    return (alert.ts, alert.source, alert.id)


def _ambiguous_ids(alerts: Sequence[Alert]) -> set[str]:
    """Ids whose position rests on the tie-break rather than on the clock.

    Ambiguous means: another alert shares this one's second but came from a
    different source, so the two orderings are equally consistent with the
    evidence. Same-source ties are not flagged - one sensor's own sequence is
    generally trustworthy, and flagging them would mark most of a busy second.
    """
    by_second: dict[object, list[Alert]] = {}
    for alert in alerts:
        by_second.setdefault(alert.ts.replace(microsecond=0), []).append(alert)

    ambiguous: set[str] = set()
    for group in by_second.values():
        if len(group) < 2:
            continue
        if len({alert.source for alert in group}) > 1:
            ambiguous.update(alert.id for alert in group)
    return ambiguous


def summarize(alert: Alert) -> str:
    """A one-line description built only from allow-listed fields.

    Every component is a rule name, a hostname, a username, an IP, a domain or
    a technique id. All are structured values from the normalizer, not prose.
    """
    parts: list[str] = [f"{alert.source} {alert.rule}"]
    if alert.host:
        parts.append(f"on {alert.host}")
    if alert.user:
        parts.append(f"as {alert.user}")
    if alert.src_ip and alert.dst_ip:
        parts.append(f"{alert.src_ip} -> {alert.dst_ip}")
    elif alert.src_ip:
        parts.append(f"from {alert.src_ip}")
    elif alert.dst_ip:
        parts.append(f"to {alert.dst_ip}")
    if alert.domain:
        parts.append(f"({alert.domain})")
    if alert.mitre_techniques:
        parts.append(f"[{', '.join(alert.mitre_techniques)}]")
    return " ".join(parts)


def build_timeline(alerts: Iterable[Alert]) -> list[TimelineEvent]:
    """Order an incident's alerts and render each as a timeline entry."""
    ordered = sorted(alerts, key=_sort_key)
    ambiguous = _ambiguous_ids(ordered)
    return [
        TimelineEvent(
            ordinal=index,
            alert_id=alert.id,
            ts=alert.ts,
            source=alert.source,
            rule=alert.rule,
            severity=alert.severity,
            host=alert.host,
            user=alert.user,
            src_ip=alert.src_ip,
            dst_ip=alert.dst_ip,
            domain=alert.domain,
            techniques=tuple(alert.mitre_techniques),
            order_ambiguous=alert.id in ambiguous,
            summary=summarize(alert),
        )
        for index, alert in enumerate(ordered)
    ]


def render_timeline(
    events: Sequence[TimelineEvent],
    *,
    technique_names: Mapping[str, str] | None = None,
) -> str:
    """Human-readable timeline for the CLI. Same allow-list applies."""
    names = technique_names or {}
    lines: list[str] = []
    for event in events:
        flag = " ~" if event.order_ambiguous else "  "
        lines.append(
            f"{event.ts:%H:%M:%S}{flag} [{event.severity.value:<8}] "
            f"{event.summary}   <{event.alert_id}>"
        )
        for technique in event.techniques:
            name = names.get(technique)
            if name:
                lines.append(f"{'':>13}  - {technique} {name}")
    if any(event.order_ambiguous for event in events):
        lines.append("")
        lines.append("  ~ order ambiguous: same second, different source")
    return "\n".join(lines)
