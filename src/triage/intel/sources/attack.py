"""MITRE ATT&CK, read from a STIX bundle in the repo. No network, ever.

The bundle at `data/attack/enterprise-attack.json` is parsed as generic STIX
2.x, so pointing `ATTACK_STIX_PATH` at the full MITRE export works unchanged -
it is the same format, just larger.

ATT&CK does not render verdicts. It answers "what is T1003.001", not "is this
bad", so every record here carries `verdict=unknown` with the descriptive
fields populated and no error. See DECISIONS D16.

This is also the only source whose text is trusted enough to show a model:
the names and tactics come from a file in our own repo, not from a response.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from triage.intel.models import Enrichment, EnrichmentTarget, TargetType, Verdict
from triage.intel.sources.base import IntelSource, as_mapping
from triage.intel.transport import FetchOutcome, Request
from triage.logging import get_logger

log = get_logger(__name__)

DEFAULT_STIX_PATH = Path("data/attack/enterprise-attack.json")
MITRE_SOURCE = "mitre-attack"

#: src/triage/intel/sources/attack.py -> repo root
REPO_ROOT = Path(__file__).resolve().parents[4]


def resolve_bundle_path(path: str | Path) -> Path:
    """Find the bundle whether or not the process started in the repo root.

    The MCP server is launched by an agent, from whatever directory that agent
    happens to be in, so a bare relative path is not enough. Try it as given,
    then relative to the repo root.
    """
    candidate = Path(path)
    if candidate.exists():
        return candidate
    if not candidate.is_absolute():
        from_root = REPO_ROOT / candidate
        if from_root.exists():
            return from_root
    # A stale absolute path in .env - a leftover container path, say - should
    # degrade to the committed copy rather than to no ATT&CK at all. Only when
    # it names the standard bundle file, though: a path pointing somewhere
    # genuinely else is a misconfiguration the operator needs to see, and
    # silently substituting a different file would hide it.
    if candidate.name == DEFAULT_STIX_PATH.name:
        shipped = REPO_ROOT / DEFAULT_STIX_PATH
        if shipped.exists():
            return shipped
    return candidate


class Technique:
    __slots__ = ("technique_id", "name", "tactics", "platforms", "is_subtechnique", "url")

    def __init__(
        self,
        technique_id: str,
        name: str,
        tactics: list[str],
        platforms: list[str],
        is_subtechnique: bool,
        url: str | None,
    ) -> None:
        self.technique_id = technique_id
        self.name = name
        self.tactics = tactics
        self.platforms = platforms
        self.is_subtechnique = is_subtechnique
        self.url = url


def parse_stix_bundle(payload: Any) -> dict[str, Technique]:
    """Index a STIX bundle by ATT&CK technique id.

    Tolerant by design: a malformed object is skipped, not fatal, so a
    truncated or partially-updated bundle still yields what it can.
    """
    index: dict[str, Technique] = {}
    objects = as_mapping(payload).get("objects")
    if not isinstance(objects, list):
        return index

    for item in objects:
        obj = as_mapping(item)
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        technique_id = None
        url = None
        for reference in obj.get("external_references") or []:
            ref = as_mapping(reference)
            if ref.get("source_name") == MITRE_SOURCE and ref.get("external_id"):
                technique_id = str(ref["external_id"]).strip().upper()
                raw_url = ref.get("url")
                url = str(raw_url) if isinstance(raw_url, str) else None
                break
        if not technique_id:
            continue

        name = obj.get("name")
        if not isinstance(name, str) or not name.strip():
            continue

        tactics: list[str] = []
        for phase in obj.get("kill_chain_phases") or []:
            kill_chain = as_mapping(phase)
            if kill_chain.get("kill_chain_name") == MITRE_SOURCE:
                phase_name = kill_chain.get("phase_name")
                if isinstance(phase_name, str) and phase_name not in tactics:
                    tactics.append(phase_name)

        platforms = [str(p) for p in (obj.get("x_mitre_platforms") or []) if isinstance(p, str)]

        index[technique_id] = Technique(
            technique_id=technique_id,
            name=name.strip(),
            tactics=tactics,
            platforms=platforms,
            is_subtechnique=bool(obj.get("x_mitre_is_subtechnique")),
            url=url,
        )
    return index


class AttackSource(IntelSource):
    name = "attack"
    supports = frozenset({TargetType.TECHNIQUE})
    network = False

    def __init__(self, stix_path: str | Path = DEFAULT_STIX_PATH) -> None:
        self.configured_path = Path(stix_path)
        self.stix_path = resolve_bundle_path(stix_path)
        self._index: dict[str, Technique] | None = None
        self.load_error: str | None = None

    # -- loading ------------------------------------------------------------

    @property
    def index(self) -> dict[str, Technique]:
        if self._index is None:
            self._index = self._load()
        return self._index

    def _load(self) -> dict[str, Technique]:
        if not self.stix_path.exists():
            self.load_error = f"ATT&CK bundle not found: {self.stix_path}"
            log.warning("attack_bundle_missing", path=str(self.stix_path))
            return {}
        try:
            payload = json.loads(self.stix_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            self.load_error = f"ATT&CK bundle unreadable: {exc}"
            log.warning("attack_bundle_unreadable", path=str(self.stix_path), error=str(exc))
            return {}
        index = parse_stix_bundle(payload)
        if self.stix_path != self.configured_path:
            log.warning(
                "attack_bundle_path_resolved",
                configured=str(self.configured_path),
                using=str(self.stix_path),
            )
        log.info("attack_bundle_loaded", path=str(self.stix_path), techniques=len(index))
        return index

    def configured(self) -> bool:
        return bool(self.index)

    # -- IntelSource --------------------------------------------------------

    def build_request(self, target: EnrichmentTarget) -> Request:  # pragma: no cover
        raise NotImplementedError("ATT&CK is a local source; use lookup_local()")

    def parse(
        self, target: EnrichmentTarget, outcome: FetchOutcome
    ) -> Enrichment:  # pragma: no cover
        raise NotImplementedError("ATT&CK is a local source; use lookup_local()")

    async def lookup_local(self, target: EnrichmentTarget) -> Enrichment:
        technique = self.index.get(target.value)
        if technique is None:
            note = "bundle_unavailable" if self.load_error else "unknown_technique"
            return self._empty(target, FetchOutcome(found=False, status=404), note=note)

        payload = {
            "technique_id": technique.technique_id,
            "name": technique.name,
            "tactics": technique.tactics,
            "platforms": technique.platforms,
            "is_subtechnique": technique.is_subtechnique,
        }
        labels = list(technique.tactics)
        if technique.is_subtechnique:
            labels.append("sub-technique")

        return Enrichment(
            indicator=target.value,
            indicator_type=target.type,
            # Descriptive, not a judgement. See the module docstring.
            verdict=Verdict.UNKNOWN,
            score=0.0,
            source=self.name,
            fetched_at=datetime.now(tz=UTC),
            cached=False,
            raw_ref=self._raw_ref(target, payload),
            labels=labels,
            attack_techniques=[technique.technique_id],
            technique_name=technique.name,
            technique_tactics=list(technique.tactics),
            stats={"platforms": len(technique.platforms)},
        )
