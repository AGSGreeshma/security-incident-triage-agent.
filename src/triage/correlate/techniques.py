"""Technique -> name and tactics, from the vendored ATT&CK STIX bundle.

Local file, no network, no MCP round trip: correlation is deterministic code
and must not depend on a service being up. The bundle is the same one the
``intel`` server reads, parsed by the same function, so the two cannot drift.

An unresolvable id is not an error. The bundle ships a useful subset and a
real deployment swaps in MITRE's full export; a technique we cannot name still
belongs on the incident, just without its tactics.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol

from triage.correlate.models import TechniqueRef
from triage.intel.sources.attack import (
    DEFAULT_STIX_PATH,
    Technique,
    parse_stix_bundle,
    resolve_bundle_path,
)
from triage.logging import get_logger

log = get_logger(__name__)


class TechniqueResolver(Protocol):
    """Looks up one ATT&CK technique."""

    def resolve(self, technique_id: str) -> TechniqueRef: ...


class AttackTechniqueResolver:
    """Resolver backed by the STIX bundle on disk. Loaded once, lazily."""

    def __init__(self, stix_path: str | Path = DEFAULT_STIX_PATH) -> None:
        self.stix_path = stix_path
        self._index: dict[str, Technique] | None = None

    @property
    def index(self) -> Mapping[str, Technique]:
        if self._index is None:
            self._index = self._load()
        return self._index

    def _load(self) -> dict[str, Technique]:
        path = resolve_bundle_path(self.stix_path)
        if not path.exists():
            # Degrade quietly and visibly: techniques keep their ids, and the
            # warning says why they have no names.
            log.warning("attack_bundle_missing", path=str(path))
            return {}
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("attack_bundle_unreadable", path=str(path), error=type(exc).__name__)
            return {}
        index = parse_stix_bundle(payload)
        log.info("attack_bundle_loaded", path=str(path), techniques=len(index))
        return index

    def resolve(self, technique_id: str) -> TechniqueRef:
        key = technique_id.strip().upper()
        technique = self.index.get(key)
        if technique is None and "." in key:
            # A sub-technique the bundle lacks still inherits its parent's
            # tactics - T1003.001 is credential-access because T1003 is.
            parent = self.index.get(key.split(".", 1)[0])
            if parent is not None:
                return TechniqueRef(technique_id=key, name=None, tactics=tuple(parent.tactics))
        if technique is None:
            return TechniqueRef(technique_id=key)
        return TechniqueRef(
            technique_id=key,
            name=technique.name,
            tactics=tuple(technique.tactics),
        )


class StaticTechniqueResolver:
    """Resolver over a literal mapping. For tests and for offline rendering."""

    def __init__(self, table: Mapping[str, tuple[str, tuple[str, ...]]] | None = None) -> None:
        self.table = dict(table or {})

    def resolve(self, technique_id: str) -> TechniqueRef:
        key = technique_id.strip().upper()
        entry = self.table.get(key)
        if entry is None:
            return TechniqueRef(technique_id=key)
        name, tactics = entry
        return TechniqueRef(technique_id=key, name=name, tactics=tuple(tactics))
