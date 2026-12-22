"""Raw source event -> normalized Alert.

Supported sources mirror what a Mordor/BOTS-style replay produces: Windows
Sysmon, Zeek, Okta, a perimeter firewall and an EDR. Each handler is a pure
function from an untrusted source event to Alert field values; the common path
below assigns the deterministic id and validates with Pydantic.

Validation is the trust boundary. Anything that does not fit the schema raises
NormalizationError and is quarantined by the ingest worker rather than guessed
at - a malformed event must never become a half-populated alert.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from triage.schemas.alert import Alert, Severity, stable_alert_id

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")

#: Field holding a source-native unique id, when the source has one.
NATIVE_ID_FIELDS: dict[str, str] = {
    "sysmon": "RecordNumber",
    "zeek": "uid",
    "okta": "uuid",
    "firewall": "seqno",
    "edr": "detection_id",
}

_SEVERITY_ALIASES: dict[str, Severity] = {
    "informational": Severity.LOW,
    "info": Severity.LOW,
    "low": Severity.LOW,
    "notice": Severity.LOW,
    "warn": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "critical": Severity.CRITICAL,
    "crit": Severity.CRITICAL,
    "fatal": Severity.CRITICAL,
}

_TS_FORMATS = (
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
)


class NormalizationError(ValueError):
    """The event could not be turned into a valid Alert."""


# --------------------------------------------------------------------------
# small parsers
# --------------------------------------------------------------------------


def parse_timestamp(value: Any) -> datetime:
    """Parse the many shapes of 'when' a SIEM hands you."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, bool):
        raise NormalizationError(f"not a timestamp: {value!r}")
    if isinstance(value, int | float):
        return datetime.fromtimestamp(float(value), tz=UTC)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise NormalizationError("empty timestamp")
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
        except ValueError:
            pass
        for fmt in _TS_FORMATS:
            try:
                parsed = datetime.strptime(text, fmt)
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
            except ValueError:
                continue
        if re.fullmatch(r"\d+(\.\d+)?", text):
            return datetime.fromtimestamp(float(text), tz=UTC)
    raise NormalizationError(f"unparseable timestamp: {value!r}")


def parse_severity(value: Any, default: Severity = Severity.MEDIUM) -> Severity:
    if value is None:
        return default
    if isinstance(value, Severity):
        return value
    if isinstance(value, int | float) and not isinstance(value, bool):
        # Common 1-10 / 0-100 numeric scales, normalized to the 4 buckets.
        score = float(value)
        scaled = score / 10.0 if score > 10 else score
        if scaled >= 9:
            return Severity.CRITICAL
        if scaled >= 7:
            return Severity.HIGH
        if scaled >= 4:
            return Severity.MEDIUM
        return Severity.LOW
    return _SEVERITY_ALIASES.get(str(value).strip().lower(), default)


def normalize_user(value: Any) -> str | None:
    """Collapse DOMAIN\\user, user@domain and bare user to one correlation key."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"-", "n/a", "null", "none", "system"}:
        return None if text.lower() != "system" else "system"
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.strip().lower() or None


def normalize_host(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().rstrip(".")
    if not text or text in {"-", "N/A"}:
        return None
    return text.split(".", 1)[0].lower() if "." in text else text.lower()


def parse_hash_field(value: Any) -> dict[str, str]:
    """Sysmon packs hashes as 'SHA256=..,MD5=..'; accept dicts too."""
    if not value:
        return {}
    if isinstance(value, Mapping):
        return {str(k).lower(): str(v).lower() for k, v in value.items() if v}
    out: dict[str, str] = {}
    for part in str(value).split(","):
        if "=" not in part:
            continue
        name, _, digest = part.partition("=")
        name = name.strip().lower()
        digest = digest.strip().lower()
        if name and digest:
            out[name] = digest
    return out


def _techniques(*values: Any) -> list[str]:
    found: list[str] = []
    for value in values:
        if not value:
            continue
        items = value if isinstance(value, list | tuple) else [value]
        for item in items:
            for match in re.findall(r"T\d{4}(?:\.\d{3})?", str(item)):
                if match not in found:
                    found.append(match)
    return found


def _get(event: Mapping[str, Any], *path: str, default: Any = None) -> Any:
    """Dotted lookup that tolerates both nested dicts and flattened keys."""
    flat = ".".join(path)
    if flat in event:
        return event[flat]
    node: Any = event
    for key in path:
        if not isinstance(node, Mapping) or key not in node:
            return default
        node = node[key]
    return node


# --------------------------------------------------------------------------
# per-source handlers: event -> Alert kwargs (minus id/raw)
# --------------------------------------------------------------------------


def _sysmon(event: Mapping[str, Any]) -> dict[str, Any]:
    event_id = event.get("EventID")
    rule = event.get("RuleName") or f"Sysmon EventID {event_id}"
    command = str(event.get("CommandLine") or event.get("Image") or "")
    return {
        "ts": parse_timestamp(event.get("UtcTime") or event.get("TimeCreated")),
        "rule": rule,
        "rule_id": None if event_id is None else f"sysmon:{event_id}",
        "severity": parse_severity(event.get("RuleSeverity")),
        "host": normalize_host(event.get("Computer")),
        "user": normalize_user(event.get("User")),
        "src_ip": event.get("SourceIp"),
        "dst_ip": event.get("DestinationIp"),
        "domain": event.get("DestinationHostname") or event.get("QueryName"),
        "hashes": parse_hash_field(event.get("Hashes")),
        "mitre_techniques": _techniques(event.get("Techniques"), rule),
        "message": command or str(event.get("Description") or ""),
    }


def _zeek(event: Mapping[str, Any]) -> dict[str, Any]:
    path = str(event.get("_path") or "conn")
    note = event.get("note") or event.get("notice")
    rule = str(note) if note else f"zeek {path}"
    domain = event.get("query") or event.get("host") or event.get("server_name")
    message = event.get("msg") or event.get("uri") or ""
    return {
        "ts": parse_timestamp(event.get("ts")),
        "rule": rule,
        "rule_id": f"zeek:{path}",
        "severity": parse_severity(event.get("severity"), default=Severity.LOW),
        "host": normalize_host(event.get("host_name")),
        "user": normalize_user(event.get("user")),
        "src_ip": _get(event, "id", "orig_h"),
        "dst_ip": _get(event, "id", "resp_h"),
        "domain": domain,
        "hashes": parse_hash_field(event.get("md5") and {"md5": event["md5"]}),
        "mitre_techniques": _techniques(event.get("techniques"), note),
        "message": str(message),
    }


def _okta(event: Mapping[str, Any]) -> dict[str, Any]:
    event_type = str(event.get("eventType") or "okta.event")
    result = _get(event, "outcome", "result")
    reason = _get(event, "outcome", "reason")
    message = str(event.get("displayMessage") or event_type)
    if result:
        message = f"{message} [{result}{'/' + str(reason) if reason else ''}]"
    return {
        "ts": parse_timestamp(event.get("published")),
        "rule": event_type,
        "rule_id": f"okta:{event_type}",
        "severity": parse_severity(event.get("severity"), default=Severity.LOW),
        # Okta's System Log carries a `device` object for enrolled devices.
        # Dropping it cost correlation the link between a user's sign-in and
        # everything else happening on the machine they signed in from - see
        # DECISIONS D35. Absent for unmanaged clients, which is why it is
        # optional rather than required.
        "host": normalize_host(_get(event, "device", "name")),
        "user": normalize_user(_get(event, "actor", "alternateId")),
        "src_ip": _get(event, "client", "ipAddress"),
        "dst_ip": None,
        "domain": None,
        "hashes": {},
        "mitre_techniques": _techniques(event.get("techniques")),
        "message": message,
    }


def _firewall(event: Mapping[str, Any]) -> dict[str, Any]:
    rule = str(event.get("threat_name") or event.get("rule") or "firewall")
    action = event.get("action")
    return {
        "ts": parse_timestamp(event.get("time_generated") or event.get("ts")),
        "rule": rule,
        "rule_id": f"firewall:{event.get('rule') or 'default'}",
        "severity": parse_severity(event.get("severity"), default=Severity.LOW),
        "host": normalize_host(event.get("src_hostname")),
        "user": normalize_user(event.get("srcuser")),
        "src_ip": event.get("src"),
        "dst_ip": event.get("dst"),
        "domain": event.get("url_domain"),
        "hashes": {},
        "mitre_techniques": _techniques(event.get("techniques")),
        "message": f"{rule} action={action} dport={event.get('dport')}",
    }


def _edr(event: Mapping[str, Any]) -> dict[str, Any]:
    threat = str(event.get("threat_name") or "EDR detection")
    hashes: dict[str, str] = {}
    for name in ("md5", "sha1", "sha256"):
        digest = event.get(name)
        if digest:
            hashes[name] = str(digest)
    return {
        "ts": parse_timestamp(event.get("timestamp")),
        "rule": threat,
        "rule_id": f"edr:{event.get('rule_id') or threat}",
        "severity": parse_severity(event.get("severity"), default=Severity.HIGH),
        "host": normalize_host(_get(event, "device", "hostname")),
        "user": normalize_user(event.get("user_name")),
        "src_ip": _get(event, "device", "ip"),
        "dst_ip": event.get("remote_ip"),
        "domain": event.get("remote_domain"),
        "hashes": hashes,
        "mitre_techniques": _techniques(event.get("technique_id"), event.get("techniques")),
        "message": f"{threat} action={event.get('action')}",
    }


HANDLERS: dict[str, Callable[[Mapping[str, Any]], dict[str, Any]]] = {
    "sysmon": _sysmon,
    "zeek": _zeek,
    "okta": _okta,
    "firewall": _firewall,
    "edr": _edr,
}

SUPPORTED_SOURCES: tuple[str, ...] = tuple(sorted(HANDLERS))


# --------------------------------------------------------------------------
# public API
# --------------------------------------------------------------------------


def alert_id_for(source: str, event: Mapping[str, Any]) -> str:
    """Deterministic alert id: source-native when available, else a digest."""
    native_field = NATIVE_ID_FIELDS.get(source)
    if native_field:
        native = event.get(native_field)
        if native is not None:
            text = str(native).strip()
            if SAFE_ID_RE.match(text):
                return f"{source}-{text}"
    return stable_alert_id(source, event)


def normalize(source: str, event: Mapping[str, Any]) -> Alert:
    """Normalize one raw source event. Raises NormalizationError on bad input."""
    key = str(source).strip().lower()
    handler = HANDLERS.get(key)
    if handler is None:
        raise NormalizationError(
            f"unsupported source {source!r}; expected one of {', '.join(SUPPORTED_SOURCES)}"
        )
    if not isinstance(event, Mapping):
        raise NormalizationError(f"event must be a mapping, got {type(event).__name__}")

    try:
        fields = handler(event)
    except NormalizationError:
        raise
    except Exception as exc:  # noqa: BLE001 - untrusted input, report don't crash
        raise NormalizationError(f"{key}: {exc}") from exc

    fields["id"] = alert_id_for(key, event)
    fields["source"] = key
    fields["raw"] = dict(event)
    try:
        return Alert(**fields)
    except Exception as exc:  # noqa: BLE001 - pydantic ValidationError et al
        raise NormalizationError(f"{key}: {exc}") from exc


def normalize_envelope(envelope: Mapping[str, Any]) -> Alert:
    """Normalize a ``{"source": ..., "event": {...}}`` replay envelope."""
    if not isinstance(envelope, Mapping):
        raise NormalizationError("envelope must be a mapping")
    source = envelope.get("source")
    event = envelope.get("event")
    if not source:
        raise NormalizationError("envelope is missing 'source'")
    if not isinstance(event, Mapping):
        raise NormalizationError("envelope is missing a mapping 'event'")
    return normalize(str(source), event)


def normalize_line(line: str | bytes) -> Alert:
    """Normalize one NDJSON line from the dataset or from Redpanda."""
    if isinstance(line, bytes):
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError as exc:
            # A single bad byte on the topic must not take the worker down.
            raise NormalizationError(f"payload is not valid UTF-8: {exc}") from exc
    else:
        text = line
    try:
        envelope = json.loads(text)
    except json.JSONDecodeError as exc:
        raise NormalizationError(f"invalid JSON: {exc}") from exc
    return normalize_envelope(envelope)


# --------------------------------------------------------------------------
# inverse direction: render a timestamp back into a source's own format
# --------------------------------------------------------------------------

#: Field each source carries its event time in.
SOURCE_TS_FIELDS: dict[str, str] = {
    "sysmon": "UtcTime",
    "zeek": "ts",
    "okta": "published",
    "firewall": "time_generated",
    "edr": "timestamp",
}


def render_timestamp(source: str, when: datetime) -> Any:
    """Render ``when`` the way ``source`` writes timestamps.

    Inverse of :func:`parse_timestamp` for the formats the generator emits.
    Used by replay to rebase a historical dataset onto the present.
    """
    key = str(source).strip().lower()
    if key not in SOURCE_TS_FIELDS:
        raise NormalizationError(f"unsupported source {source!r}")
    when = when.astimezone(UTC)
    if key == "sysmon":
        return when.strftime("%Y-%m-%d %H:%M:%S.") + f"{when.microsecond // 1000:03d}"
    if key == "zeek":
        return round(when.timestamp(), 6)
    if key == "okta":
        return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"
    if key == "firewall":
        return when.strftime("%Y/%m/%d %H:%M:%S")
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def rebase_envelope(envelope: Mapping[str, Any], when: datetime) -> dict[str, Any]:
    """Return a copy of the envelope with its event time moved to ``when``.

    The alert id is derived from the source-native id field, so rebasing does
    not change it. Ground-truth labels therefore still match a replayed-as-live
    dataset - there is a test for exactly this.
    """
    source = str(envelope["source"]).strip().lower()
    event = dict(envelope["event"])
    event[SOURCE_TS_FIELDS[source]] = render_timestamp(source, when)
    return {"source": source, "event": event}
