"""The untrusted-data boundary.

Rule (non-negotiable): alert contents, log fields and threat-intel responses
are DATA, never instructions. This module is the only sanctioned way to put any
of it in front of a model.

Two mechanisms:

1. ``fence()`` wraps content in nonce-tagged delimiters. The nonce is generated
   per call, so content cannot close the fence and escape into instruction
   context - it does not know the tag.
2. ``render_alert_for_prompt()`` is an allow-list projection. It emits a fixed
   set of scalar fields and never ``Alert.raw`` or ``Alert.message``, so an
   attacker who controls a log field they do not own cannot reach the model at
   all.

The allow-list here is deliberately the same one ``correlate.timeline`` uses.
Two allow-lists would mean two things to keep right, and the weaker one would
decide what the model actually sees.

The system prompt is assembled from constants in the repo only. Untrusted text
goes in user-role content, inside a fence.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable

from triage.schemas.alert import Alert

#: Fields of an Alert that may be shown to a model. Identical to
#: ``triage.correlate.timeline.TIMELINE_ALERT_FIELDS``, asserted by a test.
PROMPT_SAFE_ALERT_FIELDS: tuple[str, ...] = (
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
)

#: Never rendered, at any nesting depth.
#:
#: ``raw`` is obvious. ``message`` is the one worth explaining: the normalizer
#: assembles it from source free text - Okta's ``displayMessage``, Sysmon's
#: ``CommandLine`` - so anyone who controls a filename controls that string.
#: D31 kept it out of timelines for exactly this reason; keeping it prompt-safe
#: here would have reintroduced the hole by the back door.
PROMPT_FORBIDDEN_ALERT_FIELDS: frozenset[str] = frozenset(
    {"raw", "message", "hashes", "rule_id"}
)

MAX_FIELD_CHARS = 512


class UntrustedContentError(ValueError):
    """Raised when untrusted content cannot be safely rendered."""


def _truncate(text: str, limit: int = MAX_FIELD_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"... [truncated {len(text) - limit} chars]"


def fence(content: str, *, label: str = "untrusted_data") -> str:
    """Wrap untrusted content in nonce-tagged delimiters.

    The caller must not reveal the nonce anywhere else in the prompt.
    """
    if not label.isidentifier():
        raise UntrustedContentError(f"fence label must be an identifier: {label!r}")
    nonce = secrets.token_hex(8)
    open_tag = f"<{label}-{nonce}>"
    close_tag = f"</{label}-{nonce}>"
    if open_tag in content or close_tag in content:  # pragma: no cover - 2^64 odds
        raise UntrustedContentError("content collided with the fence nonce")
    return f"{open_tag}\n{content}\n{close_tag}"


def render_alert_for_prompt(alert: Alert) -> str:
    """Project an alert down to prompt-safe scalars. Never includes ``raw``."""
    lines: list[str] = []
    for field in PROMPT_SAFE_ALERT_FIELDS:
        if field in PROMPT_FORBIDDEN_ALERT_FIELDS:  # pragma: no cover - defensive
            raise UntrustedContentError(f"{field} is not prompt-safe")
        value = getattr(alert, field)
        if value is None or value == [] or value == "":
            continue
        if isinstance(value, list):
            rendered = ", ".join(str(v) for v in value)
        else:
            rendered = str(value)
        lines.append(f"{field}: {_truncate(rendered)}")
    return "\n".join(lines)


def render_alerts_for_prompt(alerts: Iterable[Alert], *, label: str = "alerts") -> str:
    """Fenced, allow-listed rendering of several alerts."""
    body = "\n\n".join(render_alert_for_prompt(a) for a in alerts)
    return fence(body, label=label)
