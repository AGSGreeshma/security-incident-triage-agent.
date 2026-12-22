"""Correlation entities and the policy that decides which ones may link.

An *entity* is a typed identifier two alerts can share: a host, a user, an IP,
a domain or a file hash. Two alerts are candidates for linking when they share
one.

The policy in this module exists because sharing an entity is not always
evidence of a shared story. ``8.8.8.8`` appears in every environment, a
monitoring account logs in everywhere, and a default gateway is on the path of
half the traffic. Linking through one of those merges unrelated incidents into
a single blob, which is the failure mode the brief singles out: *a wrongly
merged incident is worse than a split one*.

Three independent guards, in precedence order:

1. **Allow-list** - an operator says "always link through this", and it wins
   over the degree cap. Nothing in the default list; it exists so a real
   deployment can rescue an entity the cap would otherwise suppress.
2. **Denylist** - exact keys and glob patterns for entities known to be
   worthless for correlation.
3. **Degree cap** - whatever the lists missed. Degree is the number of
   distinct alerts an entity appears in; past the cap it links nothing.

Every suppression is recorded with its reason so an incident can explain what
it declined to link through, rather than silently looking under-connected.

SECURITY: entity values come from logs. They are UNTRUSTED DATA. They are
compared, counted and stored, never interpreted.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from enum import StrEnum
from fnmatch import fnmatchcase

from pydantic import BaseModel, ConfigDict, Field, field_validator

from triage.schemas.alert import Alert


class EntityKind(StrEnum):
    HOST = "host"
    USER = "user"
    IP = "ip"
    DOMAIN = "domain"
    HASH = "hash"


class SuppressionReason(StrEnum):
    """Why an entity was not used for linking."""

    DENYLIST = "denylist"
    DENY_PATTERN = "deny_pattern"
    DEGREE_CAP = "degree_cap"


class Entity(BaseModel):
    """A typed correlation key. Frozen so it can live in a set."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: EntityKind
    value: str = Field(min_length=1)

    @field_validator("value")
    @classmethod
    def _normalize(cls, value: str) -> str:
        return value.strip().lower()

    @property
    def key(self) -> str:
        return f"{self.kind.value}:{self.value}"

    def __str__(self) -> str:  # pragma: no cover - debugging convenience
        return self.key

    @classmethod
    def parse(cls, key: str) -> Entity:
        """Build an entity from a ``kind:value`` key."""
        kind, _, value = key.partition(":")
        if not value:
            raise ValueError(f"not an entity key: {key!r}")
        return cls(kind=EntityKind(kind), value=value)


# --------------------------------------------------------------------------
# Defaults
# --------------------------------------------------------------------------

#: Entities that are common everywhere and tell you nothing about a story.
#: Public resolvers, well-known anycast, placeholder accounts and the names a
#: logging pipeline substitutes when it has no value.
DEFAULT_DENY: frozenset[str] = frozenset(
    {
        # Public DNS resolvers and anycast endpoints.
        "ip:8.8.8.8",
        "ip:8.8.4.4",
        "ip:1.1.1.1",
        "ip:1.0.0.1",
        "ip:9.9.9.9",
        "ip:149.112.112.112",
        "ip:208.67.222.222",
        "ip:208.67.220.220",
        "ip:255.255.255.255",
        # Machine accounts present on every Windows host.
        "user:system",
        "user:localsystem",
        "user:nt authority\\system",
        "user:network service",
        "user:local service",
        "user:nt authority\\network service",
        "user:nt authority\\local service",
        # Placeholders a pipeline writes when a field is absent.
        "user:-",
        "user:n/a",
        "user:na",
        "user:unknown",
        "user:none",
        "user:anonymous",
        "host:-",
        "host:n/a",
        "host:unknown",
        "host:localhost",
        "domain:localhost",
        # The empty-file digest. Shows up whenever a read returned nothing.
        "hash:d41d8cd98f00b204e9800998ecf8427e",
        "hash:da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "hash:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
)

#: Glob patterns, matched against the whole ``kind:value`` key.
DEFAULT_DENY_PATTERNS: tuple[str, ...] = (
    "domain:wpad.*",  # proxy auto-discovery, broadcast by every client
    "domain:*.in-addr.arpa",  # reverse lookups
    "domain:*.ip6.arpa",
    "domain:*.local",  # mDNS
    "domain:*.arpa",
    "host:*$",  # Windows machine accounts leaking into the host field
)

#: Alerts an entity may appear in before it stops linking. Chosen to sit above
#: a busy real incident (the sample dataset's largest entity touches 12 alerts)
#: and far below a hub. Tune per environment; see DECISIONS D25.
DEFAULT_DEGREE_CAP = 25


class CorrelationPolicy(BaseModel):
    """What may link, and how far apart in time."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    window_seconds: int = Field(default=30 * 60, gt=0)
    degree_cap: int = Field(default=DEFAULT_DEGREE_CAP, gt=0)
    deny: frozenset[str] = Field(default=DEFAULT_DENY)
    deny_patterns: tuple[str, ...] = Field(default=DEFAULT_DENY_PATTERNS)
    #: Beats the degree cap. Does not beat the denylist - if an operator puts
    #: the same key in both, the explicit "never" is the safer reading.
    allow: frozenset[str] = Field(default=frozenset())

    @field_validator("deny", "allow", mode="before")
    @classmethod
    def _lower_keys(cls, value: Iterable[str]) -> frozenset[str]:
        if isinstance(value, str):
            raise ValueError("deny/allow must be a collection of keys, not a string")
        return frozenset(str(item).strip().lower() for item in value if str(item).strip())

    @field_validator("deny_patterns", mode="before")
    @classmethod
    def _lower_patterns(cls, value: Iterable[str]) -> tuple[str, ...]:
        if isinstance(value, str):
            raise ValueError("deny_patterns must be a collection, not a string")
        return tuple(str(item).strip().lower() for item in value if str(item).strip())

    def suppression_for(self, entity: Entity, degree: int) -> SuppressionReason | None:
        """Why this entity may not link, or None if it may.

        ``degree`` is the number of distinct alerts holding the entity.
        """
        key = entity.key
        if key in self.deny:
            return SuppressionReason.DENYLIST
        for pattern in self.deny_patterns:
            if fnmatchcase(key, pattern):
                return SuppressionReason.DENY_PATTERN
        if key in self.allow:
            return None
        if degree > self.degree_cap:
            return SuppressionReason.DEGREE_CAP
        return None

    @classmethod
    def from_settings(cls, settings: object) -> CorrelationPolicy:
        """Build from ``triage.config.Settings`` without importing it."""
        deny = set(DEFAULT_DENY)
        extra_deny = _split_list(getattr(settings, "correlate_deny_extra", ""))
        deny.update(extra_deny)
        return cls(
            window_seconds=int(getattr(settings, "correlate_window_seconds", 30 * 60)),
            degree_cap=int(getattr(settings, "correlate_degree_cap", DEFAULT_DEGREE_CAP)),
            deny=frozenset(deny),
            allow=frozenset(_split_list(getattr(settings, "correlate_allow", ""))),
        )


def _split_list(value: object) -> list[str]:
    """Parse a comma-separated env value into keys."""
    if not value:
        return []
    if isinstance(value, str):
        return [part.strip().lower() for part in value.split(",") if part.strip()]
    if isinstance(value, Sequence):
        return [str(part).strip().lower() for part in value if str(part).strip()]
    return []


# --------------------------------------------------------------------------
# Extraction
# --------------------------------------------------------------------------


def _usable_ip(value: str | None) -> str | None:
    """Return the IP if it can identify something, else None.

    Loopback, link-local, unspecified, multicast and broadcast addresses
    identify no particular machine, so they are not entities at all - there is
    nothing for a denylist to decide about.

    Private addresses ARE kept. Internal pivots are the substance of lateral
    movement, and an RFC1918 address identifies a host just as well as a public
    one does. Hubs among them (gateways, resolvers) are what the degree cap and
    the denylist are for.
    """
    if not value:
        return None
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return None
    if isinstance(addr, ipaddress.IPv4Address) and addr == ipaddress.IPv4Address("255.255.255.255"):
        return None
    return str(addr)


def extract_entities(alert: Alert) -> frozenset[Entity]:
    """Every correlation entity carried by one alert.

    Deliberately narrow: the five kinds the brief names, and nothing derived
    from free text. No rule names, no message parsing, nothing out of ``raw``.
    """
    found: set[Entity] = set()
    if alert.host:
        found.add(Entity(kind=EntityKind.HOST, value=alert.host))
    if alert.user:
        found.add(Entity(kind=EntityKind.USER, value=alert.user))
    for ip in (alert.src_ip, alert.dst_ip):
        usable = _usable_ip(ip)
        if usable:
            found.add(Entity(kind=EntityKind.IP, value=usable))
    if alert.domain:
        found.add(Entity(kind=EntityKind.DOMAIN, value=alert.domain))
    for digest in alert.hashes.values():
        if digest:
            found.add(Entity(kind=EntityKind.HASH, value=digest))
    return frozenset(found)


def entity_index(alerts: Iterable[Alert]) -> dict[Entity, list[str]]:
    """Entity -> the alert ids holding it, each list sorted and de-duplicated.

    This is a group-by, so it does not depend on the order ``alerts`` arrives
    in. Every order-independence property downstream rests on that.
    """
    index: dict[Entity, set[str]] = {}
    for alert in alerts:
        for entity in extract_entities(alert):
            index.setdefault(entity, set()).add(alert.id)
    return {entity: sorted(ids) for entity, ids in index.items()}


def degrees(index: Mapping[Entity, Sequence[str]]) -> dict[Entity, int]:
    """Entity -> how many distinct alerts hold it."""
    return {entity: len(ids) for entity, ids in index.items()}
