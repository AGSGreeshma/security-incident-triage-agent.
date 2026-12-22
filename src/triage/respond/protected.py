"""Protected assets: the targets an automated plan may not touch.

Isolating a domain controller stops authentication for the entire estate.
Disabling the incident-response account locks out the people responding.
Blocking the VPN concentrator cuts off everyone working remotely, including
whoever is about to fix it. Each of these is a plausible-looking containment
action and a self-inflicted outage.

So the planner may propose them, but a plan containing one is **blocked**
unless the action carries ``needs_senior_approval``. That flag is not the
planner's to set casually - it is set by ``require_senior`` here, in code,
when the target is recognised as protected, and the effect is that the plan
cannot be approved by an ordinary analyst token.

Deliberately a deny-list of names and patterns rather than a lookup against a
CMDB: there is no CMDB in this system, and inventing one would mean the
protection depends on data nobody maintains. A short list of names that an
operator reads and recognises is a control they can actually verify.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from triage.respond.tools import TargetKind


class ProtectionReason(StrEnum):
    """Why a target is protected. Shown to the analyst, so it has to explain."""

    DOMAIN_CONTROLLER = "domain_controller"
    CRITICAL_SERVER = "critical_server"
    SECURITY_TOOLING = "security_tooling"
    ANALYST_ACCOUNT = "analyst_account"
    SERVICE_ACCOUNT = "service_account"
    NETWORK_INFRASTRUCTURE = "network_infrastructure"
    BREAK_GLASS = "break_glass"


EXPLANATIONS: dict[ProtectionReason, str] = {
    ProtectionReason.DOMAIN_CONTROLLER: (
        "isolating a domain controller stops authentication for the whole estate"
    ),
    ProtectionReason.CRITICAL_SERVER: (
        "a production system whose loss is a bigger incident than the one being contained"
    ),
    ProtectionReason.SECURITY_TOOLING: (
        "cutting this off blinds the team that is responding"
    ),
    ProtectionReason.ANALYST_ACCOUNT: (
        "disabling a responder's account locks out the people handling the incident"
    ),
    ProtectionReason.SERVICE_ACCOUNT: (
        "an account automation depends on; disabling it fails jobs silently"
    ),
    ProtectionReason.NETWORK_INFRASTRUCTURE: (
        "blocking this disconnects everyone, including whoever would undo it"
    ),
    ProtectionReason.BREAK_GLASS: (
        "the emergency account that exists for exactly this situation"
    ),
}


#: Hosts. Matched against the normalizer's short lowercase hostnames.
DEFAULT_PROTECTED_HOSTS: dict[str, ProtectionReason] = {
    "dc-01": ProtectionReason.DOMAIN_CONTROLLER,
    "dc-02": ProtectionReason.DOMAIN_CONTROLLER,
    "dc-core-01": ProtectionReason.DOMAIN_CONTROLLER,
    "vpn-gw-01": ProtectionReason.NETWORK_INFRASTRUCTURE,
    "fw-edge-01": ProtectionReason.NETWORK_INFRASTRUCTURE,
    "siem-01": ProtectionReason.SECURITY_TOOLING,
    "edr-console": ProtectionReason.SECURITY_TOOLING,
    "backup-01": ProtectionReason.CRITICAL_SERVER,
    "sql-prod-01": ProtectionReason.CRITICAL_SERVER,
}

#: Patterns, matched against the whole name and against its first DNS label.
#:
#: Deliberately generous. These patterns over-match - "dc[0-9]*" also catches
#: a host called "dc2fileshare" - and that is the direction to err in. A false
#: positive here costs an analyst one extra confirmation; a false negative
#: isolates a domain controller.
DEFAULT_PROTECTED_HOST_PATTERNS: dict[str, ProtectionReason] = {
    "dc-*": ProtectionReason.DOMAIN_CONTROLLER,
    "dc[0-9]*": ProtectionReason.DOMAIN_CONTROLLER,
    "*-dc-*": ProtectionReason.DOMAIN_CONTROLLER,
    "*-dc[0-9]*": ProtectionReason.DOMAIN_CONTROLLER,
    "fw-*": ProtectionReason.NETWORK_INFRASTRUCTURE,
    "fw[0-9]*": ProtectionReason.NETWORK_INFRASTRUCTURE,
    "vpn-*": ProtectionReason.NETWORK_INFRASTRUCTURE,
    "vpn[0-9]*": ProtectionReason.NETWORK_INFRASTRUCTURE,
    "siem-*": ProtectionReason.SECURITY_TOOLING,
    "siem[0-9]*": ProtectionReason.SECURITY_TOOLING,
    "edr-*": ProtectionReason.SECURITY_TOOLING,
}

#: Accounts.
DEFAULT_PROTECTED_USERS: dict[str, ProtectionReason] = {
    "administrator": ProtectionReason.BREAK_GLASS,
    "break-glass": ProtectionReason.BREAK_GLASS,
    "root": ProtectionReason.BREAK_GLASS,
    "soc-analyst": ProtectionReason.ANALYST_ACCOUNT,
    "ir-oncall": ProtectionReason.ANALYST_ACCOUNT,
    "admin.ops": ProtectionReason.ANALYST_ACCOUNT,
    "analyst": ProtectionReason.ANALYST_ACCOUNT,
    "svc-backup": ProtectionReason.SERVICE_ACCOUNT,
    "svc-monitoring": ProtectionReason.SERVICE_ACCOUNT,
}

DEFAULT_PROTECTED_USER_PATTERNS: dict[str, ProtectionReason] = {
    "svc-*": ProtectionReason.SERVICE_ACCOUNT,
    "svc_*": ProtectionReason.SERVICE_ACCOUNT,
    "*-svc": ProtectionReason.SERVICE_ACCOUNT,
    "soc-*": ProtectionReason.ANALYST_ACCOUNT,
    "ir-*": ProtectionReason.ANALYST_ACCOUNT,
    # The accounts that approve plans. Disabling one of these, or revoking its
    # sessions, would lock out the only identity that can approve or reject
    # the very plan proposing it. See models.ANALYST_ACTOR_PREFIX.
    "analyst-*": ProtectionReason.ANALYST_ACCOUNT,
    "analyst.*": ProtectionReason.ANALYST_ACCOUNT,
    "analyst_*": ProtectionReason.ANALYST_ACCOUNT,
    "*-analyst": ProtectionReason.ANALYST_ACCOUNT,
}

#: Networks whose addresses must not be blocked at the edge.
DEFAULT_PROTECTED_NETWORKS: dict[str, ProtectionReason] = {
    "127.0.0.0/8": ProtectionReason.NETWORK_INFRASTRUCTURE,
    "10.4.0.0/24": ProtectionReason.CRITICAL_SERVER,  # the dataset's server VLAN
    "8.8.8.8/32": ProtectionReason.NETWORK_INFRASTRUCTURE,
    "1.1.1.1/32": ProtectionReason.NETWORK_INFRASTRUCTURE,
}


@dataclass(frozen=True)
class Protection:
    """The verdict on one target."""

    protected: bool
    reason: ProtectionReason | None = None
    matched: str = ""
    explanation: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "protected": self.protected,
            "reason": self.reason.value if self.reason else None,
            "matched": self.matched,
            "explanation": self.explanation,
        }


NOT_PROTECTED = Protection(protected=False)


@dataclass(frozen=True)
class ProtectedAssets:
    """The policy. Frozen, so a plan cannot widen it while being validated."""

    hosts: dict[str, ProtectionReason] = field(
        default_factory=lambda: dict(DEFAULT_PROTECTED_HOSTS)
    )
    host_patterns: dict[str, ProtectionReason] = field(
        default_factory=lambda: dict(DEFAULT_PROTECTED_HOST_PATTERNS)
    )
    users: dict[str, ProtectionReason] = field(
        default_factory=lambda: dict(DEFAULT_PROTECTED_USERS)
    )
    user_patterns: dict[str, ProtectionReason] = field(
        default_factory=lambda: dict(DEFAULT_PROTECTED_USER_PATTERNS)
    )
    networks: dict[str, ProtectionReason] = field(
        default_factory=lambda: dict(DEFAULT_PROTECTED_NETWORKS)
    )

    def check(self, kind: TargetKind, target: str) -> Protection:
        """Is this target protected? Exact names before patterns."""
        value = target.strip().lower()
        if not value:
            return NOT_PROTECTED

        if kind is TargetKind.HOST:
            # A host arrives either short ("siem-01") or fully qualified
            # ("siem-01.gamma.local"). Both must hit the same entry, or the
            # protection depends on which log field the name came from.
            return self._lookup(value, self.hosts, self.host_patterns, value.split(".", 1)[0])
        if kind is TargetKind.USER:
            # Likewise an account, which may arrive bare, as a UPN
            # ("sam@gamma.local") or down-level ("GAMMA\\sam").
            return self._lookup(value, self.users, self.user_patterns, *_account_forms(value))
        return self._check_ip(value)

    @staticmethod
    def _lookup(
        value: str,
        exact: dict[str, ProtectionReason],
        patterns: dict[str, ProtectionReason],
        *alternatives: str,
    ) -> Protection:
        """Exact names before patterns, over every form of the name."""
        forms = [value, *(alt for alt in alternatives if alt and alt != value)]
        for form in forms:
            reason = exact.get(form)
            if reason is not None:
                return Protection(True, reason, form, EXPLANATIONS[reason])
        for pattern, pattern_reason in sorted(patterns.items()):
            for form in forms:
                if fnmatch.fnmatchcase(form, pattern):
                    return Protection(
                        True, pattern_reason, pattern, EXPLANATIONS[pattern_reason]
                    )
        return NOT_PROTECTED

    def _check_ip(self, value: str) -> Protection:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return NOT_PROTECTED
        for cidr, reason in sorted(self.networks.items()):
            try:
                network = ipaddress.ip_network(cidr, strict=False)
            except ValueError:  # pragma: no cover - config error
                continue
            if address.version == network.version and address in network:
                return Protection(True, reason, cidr, EXPLANATIONS[reason])
        return NOT_PROTECTED

    def with_extra(
        self,
        *,
        hosts: Iterable[str] = (),
        users: Iterable[str] = (),
        networks: Iterable[str] = (),
        reason: ProtectionReason = ProtectionReason.CRITICAL_SERVER,
    ) -> ProtectedAssets:
        """A policy with more protected targets. Never fewer."""
        return ProtectedAssets(
            hosts={**self.hosts, **{h.strip().lower(): reason for h in hosts if h.strip()}},
            host_patterns=dict(self.host_patterns),
            users={**self.users, **{u.strip().lower(): reason for u in users if u.strip()}},
            user_patterns=dict(self.user_patterns),
            networks={**self.networks, **{n.strip(): reason for n in networks if n.strip()}},
        )

    @classmethod
    def from_settings(cls, settings: object) -> ProtectedAssets:
        def split(name: str) -> list[str]:
            raw = getattr(settings, name, "") or ""
            return [part.strip() for part in str(raw).split(",") if part.strip()]

        return cls().with_extra(
            hosts=split("protected_hosts"),
            users=split("protected_users"),
            networks=split("protected_networks"),
        )

    def summary(self) -> list[str]:
        return [
            f"hosts: {len(self.hosts)} exact, {len(self.host_patterns)} patterns",
            f"users: {len(self.users)} exact, {len(self.user_patterns)} patterns",
            f"networks: {len(self.networks)}",
        ]


def _account_forms(value: str) -> tuple[str, ...]:
    """Every spelling of one account, so protection does not depend on format.

    ``GAMMA\\sam``, ``sam@gamma.local`` and ``sam`` are one account, and a
    protection list that catches only the form a particular log happens to use
    is not a protection list.
    """
    forms = {value}
    if "\\" in value:
        forms.add(value.rsplit("\\", 1)[-1])
    if "@" in value:
        forms.add(value.split("@", 1)[0])
    if ":" in value:  # analyst:sam@gamma.local, the approval identity form
        tail = value.split(":", 1)[-1]
        forms.add(tail)
        forms.add(tail.split("@", 1)[0])
    return tuple(sorted(form for form in forms if form))


def require_senior(kind: TargetKind, target: str, assets: ProtectedAssets) -> bool:
    """Does an action on this target need senior approval?"""
    return assets.check(kind, target).protected
