"""The one place this system talks to a model.

Everything goes through the LiteLLM gateway over plain HTTP. There is no
provider SDK in this repo and no provider base URL in the code: the
application names a *logical* model (``triage-primary``), and the mapping to
anthropic/openai/anything lives in ``docker/litellm/config.yaml``. Swapping a
model, or failing one over, is a config change.

Why that matters beyond tidiness: the gateway is where the key lives, where
spend is counted and where every call is logged. A direct SDK call would be an
untraced, unbudgeted egress - invisible to the audit story this system is
supposed to tell.

**Temperature is pinned to 0** and cannot be overridden by a caller. Triage is
a classification with legal consequences for whoever acts on it; sampling
variation is not a feature here.

**Fallback happens twice, deliberately.** The gateway's router fails over
between models for provider-side errors (see ``fallbacks:`` in its config).
This client fails over *again*, across logical names, when the gateway itself
answers with an error or does not answer at all. One covers a bad model, the
other covers a bad gateway response; the result records which model actually
replied, so a trace shows it.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx

from triage.logging import get_logger

log = get_logger(__name__)

#: Triage is a classification, not a composition. Pinned, not a default.
TEMPERATURE = 0.0

DEFAULT_TIMEOUT_SECONDS = 45.0
DEFAULT_MAX_TOKENS = 1500

#: Keys that must never be logged if they appear in a request.
_SENSITIVE_HEADERS = frozenset({"authorization", "x-api-key", "api-key"})
REDACTED = "***redacted***"


class GatewayError(RuntimeError):
    """The gateway could not produce a completion."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class GatewayUnavailable(GatewayError):
    """The gateway could not be reached at all, on any model."""


@dataclass(slots=True)
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0

    @classmethod
    def from_payload(cls, payload: Mapping[str, Any] | None) -> Usage:
        data = payload or {}
        prompt = int(data.get("prompt_tokens") or 0)
        completion = int(data.get("completion_tokens") or 0)
        total = int(data.get("total_tokens") or (prompt + completion))
        return cls(prompt_tokens=prompt, completion_tokens=completion, total_tokens=total)


@dataclass(slots=True)
class Attempt:
    """One try at one logical model. Kept even when it failed."""

    model: str
    ok: bool
    error: str | None = None
    latency_ms: float = 0.0


@dataclass(slots=True)
class Completion:
    """What came back, plus what it cost to get it."""

    text: str
    #: The logical name that was asked.
    model_requested: str
    #: What the gateway says actually answered. Differs from
    #: ``model_requested`` when the router failed over inside the gateway.
    #: Still a logical name: LiteLLM echoes the alias it was asked for.
    model_used: str
    #: The provider model behind the alias - "openai/gpt-4.1" - read from
    #: LiteLLM's ``x-litellm-model-name`` header. Empty when the gateway did
    #: not say. Reported, never matched on: the alias is what routing means,
    #: and a report that only names the alias cannot say what answered.
    provider_model: str = ""
    usage: Usage = field(default_factory=Usage)
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    #: Every logical model tried, in order. Length > 1 means this client
    #: failed over.
    attempts: list[Attempt] = field(default_factory=list)

    @property
    def used_fallback(self) -> bool:
        """True when the answer did not come from the first choice."""
        if len(self.attempts) > 1:
            return True
        return bool(self.model_used) and not self.model_used.endswith(self.model_requested)

    def as_trace_metadata(self) -> dict[str, Any]:
        return {
            "model_requested": self.model_requested,
            "model_used": self.model_used,
            "provider_model": self.provider_model,
            "used_fallback": self.used_fallback,
            "prompt_tokens": self.usage.prompt_tokens,
            "completion_tokens": self.usage.completion_tokens,
            "total_tokens": self.usage.total_tokens,
            "cost_usd": round(self.cost_usd, 6),
            "latency_ms": round(self.latency_ms, 1),
            "attempts": [
                {"model": a.model, "ok": a.ok, "error": a.error} for a in self.attempts
            ],
        }


#: 4xx statuses that a different model might still answer. Everything else in
#: the 4xx range is about the request, not the model: a bad payload, a missing
#: credential, a content refusal. 404 is here because the proxy returns it for
#: a logical name it does not know, and the fallback name may well exist.
RETRYABLE_4XX: frozenset[int] = frozenset({404, 408, 409, 425, 429})


def _worth_failing_over(status: int | None) -> bool:
    """Should the next model in the chain be tried after this failure?"""
    if status is None:
        return True  # transport error: the next call may reach a healthy pod
    if 400 <= status < 500:
        return status in RETRYABLE_4XX
    return True


def safe_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Headers with credentials replaced, for logging."""
    return {
        key: (REDACTED if key.lower() in _SENSITIVE_HEADERS else value)
        for key, value in headers.items()
    }


class LLMClient:
    """Protocol-ish base. ``FakeLLM`` implements the same ``complete``."""

    async def complete(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        model: str | None = None,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        response_format_json: bool = True,
    ) -> Completion:  # pragma: no cover - interface
        raise NotImplementedError

    async def aclose(self) -> None:  # pragma: no cover - interface
        return None


class LiteLLMGateway(LLMClient):
    """OpenAI-shaped chat completions against the LiteLLM proxy."""

    def __init__(
        self,
        base_url: str,
        api_key: str = "",
        *,
        model: str = "triage-primary",
        fallback_model: str | None = "triage-fallback",
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.fallback_model = fallback_model
        self.timeout_seconds = timeout_seconds
        self._client = client
        self._owns_client = client is None

    def _http(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self.timeout_seconds)
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
            self._client = None

    def _headers(self) -> dict[str, str]:
        headers = {"content-type": "application/json"}
        if self.api_key:
            headers["authorization"] = f"Bearer {self.api_key}"
        return headers

    def _chain(self, model: str | None) -> list[str]:
        """Logical models to try, in order, without duplicates."""
        chain = [model or self.model]
        if self.fallback_model and self.fallback_model not in chain:
            chain.append(self.fallback_model)
        return chain

    async def complete(
        self,
        messages: Sequence[Mapping[str, str]],
        *,
        model: str | None = None,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        response_format_json: bool = True,
    ) -> Completion:
        attempts: list[Attempt] = []
        last_error: GatewayError | None = None
        chain = self._chain(model)

        for candidate in chain:
            started = time.perf_counter()
            try:
                completion = await self._call(
                    messages,
                    candidate,
                    max_tokens=max_tokens,
                    response_format_json=response_format_json,
                )
            except GatewayError as exc:
                elapsed = (time.perf_counter() - started) * 1000
                attempts.append(
                    Attempt(model=candidate, ok=False, error=str(exc), latency_ms=elapsed)
                )
                last_error = exc
                log.warning(
                    "gateway_model_failed",
                    model=candidate,
                    error=str(exc),
                    status=exc.status,
                    remaining=len(chain) - len(attempts),
                )
                if not _worth_failing_over(exc.status):
                    # A rejected request will be rejected by the next model
                    # too: a bad payload, a missing key, a refusal. Trying the
                    # fallback spends a second call to learn the same thing.
                    break
                continue

            attempts.append(
                Attempt(model=candidate, ok=True, latency_ms=completion.latency_ms)
            )
            completion.model_requested = chain[0]
            completion.attempts = attempts
            if len(attempts) > 1:
                log.info(
                    "gateway_fallback_used",
                    requested=chain[0],
                    answered_by=candidate,
                    model_used=completion.model_used,
                )
            return completion

        # Everything in the chain failed. The caller decides what that means;
        # for triage it means needs_human, never a crash.
        raise GatewayUnavailable(
            f"no model answered (tried {', '.join(chain)}): {last_error}",
            status=getattr(last_error, "status", None),
        )

    async def _call(
        self,
        messages: Sequence[Mapping[str, str]],
        model: str,
        *,
        max_tokens: int,
        response_format_json: bool,
    ) -> Completion:
        payload: dict[str, Any] = {
            "model": model,
            "messages": list(messages),
            "temperature": TEMPERATURE,
            "max_tokens": max_tokens,
        }
        if response_format_json:
            payload["response_format"] = {"type": "json_object"}

        url = f"{self.base_url}/v1/chat/completions"
        started = time.perf_counter()
        try:
            response = await self._http().post(url, json=payload, headers=self._headers())
        except httpx.TimeoutException as exc:
            raise GatewayError(f"timeout after {self.timeout_seconds}s") from exc
        except httpx.HTTPError as exc:
            raise GatewayUnavailable(f"transport error: {type(exc).__name__}") from exc
        elapsed = (time.perf_counter() - started) * 1000

        if response.status_code >= 400:
            # The body can echo a provider's message; keep the status only.
            raise GatewayError(f"HTTP {response.status_code}", status=response.status_code)

        try:
            body = response.json()
        except (json.JSONDecodeError, ValueError) as exc:
            raise GatewayError("gateway returned a non-JSON body") from exc

        choices = body.get("choices") or []
        if not choices:
            raise GatewayError("gateway returned no choices")
        message = (choices[0] or {}).get("message") or {}
        text = message.get("content")
        if not isinstance(text, str) or not text.strip():
            raise GatewayError("gateway returned an empty completion")

        return Completion(
            text=text,
            model_requested=model,
            model_used=str(body.get("model") or model),
            provider_model=str(response.headers.get("x-litellm-model-name") or ""),
            usage=Usage.from_payload(body.get("usage")),
            cost_usd=_cost_from(body, response.headers),
            latency_ms=elapsed,
        )

    async def health(self) -> bool:
        """True when the gateway answers its liveness probe."""
        try:
            response = await self._http().get(
                f"{self.base_url}/health/liveliness", timeout=5.0
            )
            return response.status_code == 200
        except httpx.HTTPError:
            return False


def _cost_from(body: Mapping[str, Any], headers: Mapping[str, str]) -> float:
    """Pull the call's cost out of wherever LiteLLM put it.

    The proxy reports spend in a response header on some versions and inside
    the usage block on others. Missing cost is reported as 0.0 rather than
    guessed - an invented number in a budget report is worse than a blank.
    """
    header = headers.get("x-litellm-response-cost")
    if header:
        try:
            return float(header)
        except ValueError:
            pass
    usage = body.get("usage")
    if isinstance(usage, Mapping):
        for key in ("cost", "response_cost", "total_cost"):
            value = usage.get(key)
            if isinstance(value, (int, float)):
                return float(value)
    hidden = body.get("_hidden_params")
    if isinstance(hidden, Mapping):
        value = hidden.get("response_cost")
        if isinstance(value, (int, float)):
            return float(value)
    return 0.0


def gateway_from_settings(settings: Any) -> LiteLLMGateway:
    return LiteLLMGateway(
        base_url=getattr(settings, "litellm_base_url", "http://localhost:4000"),
        api_key=getattr(settings, "litellm_master_key", ""),
        model=getattr(settings, "triage_model", "triage-primary"),
        fallback_model=getattr(settings, "triage_model_fallback", "triage-fallback") or None,
        timeout_seconds=float(getattr(settings, "triage_timeout_seconds", DEFAULT_TIMEOUT_SECONDS)),
    )
