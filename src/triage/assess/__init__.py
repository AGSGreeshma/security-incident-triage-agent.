"""LangGraph triage: severity, confidence and cited evidence per incident.

    load -> enrich -> triage -> validate -> (auto_close | needs_action | needs_human)

Three boundaries hold here and are worth naming:

* Every model call goes through ``triage.llm.gateway``. No provider SDK.
* The prompt is built from timeline records and ``prompt_safe()`` enrichment
  only. ``Alert.raw`` and vendor free text have no path into it.
* Citations are checked against what exists in this run, and the decision
  comes from a routing table in ``validation.py`` - not from the model.
"""

from triage.assess.enrich import (
    Enricher,
    EnrichmentOutcome,
    MCPToolEnricher,
    NullEnricher,
    ServiceEnricher,
    enrich_incident,
    indicators_for,
)
from triage.assess.graph import (
    TriageConfig,
    TriageState,
    build_graph,
    render_result,
    run_triage,
)
from triage.assess.models import (
    Decision,
    EvidenceKind,
    EvidenceRef,
    TriageFailure,
    TriageResult,
    TriageVerdict,
    input_digest,
)
from triage.assess.prompts import SYSTEM_PROMPT, TriagePrompt, build_prompt
from triage.assess.repository import (
    InMemoryTriageRepository,
    PostgresTriageRepository,
    TriageRepository,
    triage_repository_for,
)
from triage.assess.validation import (
    AUTO_CLOSE_MIN_CONFIDENCE,
    MIN_DECISION_CONFIDENCE,
    CitationUniverse,
    ValidationOutcome,
    apply_penalty,
    enrichment_penalty,
    may_auto_close,
    route,
    validate_citations,
)

__all__ = [
    "AUTO_CLOSE_MIN_CONFIDENCE",
    "MIN_DECISION_CONFIDENCE",
    "SYSTEM_PROMPT",
    "CitationUniverse",
    "Decision",
    "Enricher",
    "EnrichmentOutcome",
    "EvidenceKind",
    "EvidenceRef",
    "InMemoryTriageRepository",
    "MCPToolEnricher",
    "NullEnricher",
    "PostgresTriageRepository",
    "ServiceEnricher",
    "TriageConfig",
    "TriageFailure",
    "TriagePrompt",
    "TriageRepository",
    "TriageResult",
    "TriageState",
    "TriageVerdict",
    "ValidationOutcome",
    "apply_penalty",
    "build_graph",
    "build_prompt",
    "enrich_incident",
    "enrichment_penalty",
    "indicators_for",
    "input_digest",
    "may_auto_close",
    "render_result",
    "route",
    "run_triage",
    "triage_repository_for",
    "validate_citations",
]
