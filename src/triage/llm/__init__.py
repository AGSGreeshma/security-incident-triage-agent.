"""Model access, via the LiteLLM gateway and nothing else.

Every model call in this system goes through ``LiteLLMGateway``. There is no
provider SDK anywhere in the tree, which is checked by a test rather than by
convention: logical model names and the fallback chain live in the gateway's
config, so a model swap is a config change and never a code change.

``triage.llm.fake`` provides deterministic stand-ins so tests and CI need no
API key and no network.
"""

from triage.llm.fake import DeadLLM, FakeCall, HeuristicLLM, HeuristicRules, ScriptedLLM
from triage.llm.gateway import (
    TEMPERATURE,
    Attempt,
    Completion,
    GatewayError,
    GatewayUnavailable,
    LiteLLMGateway,
    LLMClient,
    Usage,
    gateway_from_settings,
    safe_headers,
)

__all__ = [
    "TEMPERATURE",
    "Attempt",
    "Completion",
    "DeadLLM",
    "FakeCall",
    "GatewayError",
    "GatewayUnavailable",
    "HeuristicLLM",
    "HeuristicRules",
    "LLMClient",
    "LiteLLMGateway",
    "ScriptedLLM",
    "Usage",
    "gateway_from_settings",
    "safe_headers",
]
