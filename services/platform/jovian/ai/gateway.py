"""AI gateway: the one place every engine calls a language model through.

- Provider-agnostic: any OpenAI-compatible endpoint (OpenRouter, Azure OpenAI, vLLM, Ollama).
- Concurrency limit per process (replaces the old global lock that allowed only one call).
- Cache keyed by (purpose, prompt version, model, messages, params).
- Retries with exponential backoff on transient errors.
- Usage recorded per call (tokens, latency, cache hit) for cost tracking and budgets.

Phase 2 engines build prompts; the gateway handles everything around the call.
Repository content passed in messages is data: callers must keep it in user
messages and never let it alter the system prompt.
"""
import hashlib
import json
import logging
import random
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class AIRequest:
    purpose: str  # e.g. "sast.triage", "threat_model.stride"
    messages: list[dict[str, str]]
    prompt_version: str = "v1"
    model: str | None = None  # None -> gateway default
    temperature: float = 0.0
    max_tokens: int = 2000
    json_output: bool = False


@dataclass
class AIResponse:
    content: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cached: bool = False
    latency_ms: int = 0

    def json(self) -> Any:
        return json.loads(self.content)


RATE_LIMIT_BASE_SECONDS = 10.0
MAX_RATE_LIMIT_WAIT_SECONDS = 90.0


class TransientAIError(Exception):
    """Retryable provider failure (rate limit, timeout, 5xx)."""

    def __init__(self, message: str, *, retry_after: float | None = None, rate_limited: bool = False) -> None:
        super().__init__(message)
        self.retry_after = retry_after  # seconds the provider asked us to wait, if it said
        self.rate_limited = rate_limited


class AIProvider(Protocol):
    def complete(self, request: AIRequest, model: str) -> AIResponse: ...


class AICache(Protocol):
    def get(self, key: str) -> str | None: ...
    def set(self, key: str, value: str, ttl_seconds: int) -> None: ...


@dataclass
class UsageRecord:
    purpose: str
    prompt_version: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    cached: bool
    latency_ms: int
    organization_id: uuid.UUID | None = None
    scan_id: uuid.UUID | None = None


UsageRecorder = Callable[[UsageRecord], None]


@dataclass
class AIGateway:
    provider: AIProvider
    default_model: str
    cache: AICache | None = None
    cache_ttl_seconds: int = 7 * 24 * 3600
    max_concurrency: int = 4
    max_retries: int = 3
    backoff_base_seconds: float = 1.0
    record_usage: UsageRecorder | None = None
    _sem: threading.BoundedSemaphore = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._sem = threading.BoundedSemaphore(self.max_concurrency)

    def cache_key(self, request: AIRequest, model: str) -> str:
        payload = json.dumps(
            {**asdict(request), "model": model}, sort_keys=True, separators=(",", ":")
        )
        return "jovian:ai-cache:" + hashlib.sha256(payload.encode()).hexdigest()

    def complete(
        self,
        request: AIRequest,
        *,
        organization_id: uuid.UUID | None = None,
        scan_id: uuid.UUID | None = None,
    ) -> AIResponse:
        model = request.model or self.default_model
        key = self.cache_key(request, model)

        if self.cache is not None:
            hit = self.cache.get(key)
            if hit is not None:
                response = AIResponse(**json.loads(hit))
                response.cached = True
                self._record(request, response, organization_id, scan_id)
                return response

        response = self._call_with_retries(request, model)

        if self.cache is not None:
            stored = asdict(response)
            stored["cached"] = False
            self.cache.set(key, json.dumps(stored), self.cache_ttl_seconds)
        self._record(request, response, organization_id, scan_id)
        return response

    def _call_with_retries(self, request: AIRequest, model: str) -> AIResponse:
        attempt = 0
        while True:
            attempt += 1
            started = time.monotonic()
            try:
                with self._sem:
                    response = self.provider.complete(request, model)
                response.latency_ms = int((time.monotonic() - started) * 1000)
                if request.json_output:
                    response.json()  # fail fast on malformed JSON (counts as transient: models do recover)
                return response
            except (TransientAIError, json.JSONDecodeError) as e:
                if attempt > self.max_retries:
                    raise
                delay = self.backoff_base_seconds * (2 ** (attempt - 1)) * (0.5 + random.random() / 2)  # noqa: S311
                if isinstance(e, TransientAIError) and e.rate_limited:
                    # Per-minute quotas need tens of seconds, not the sub-second backoff that suits blips.
                    wanted = e.retry_after
                    if wanted is None:
                        wanted = RATE_LIMIT_BASE_SECONDS * 2 ** (attempt - 1)
                    delay = min(max(delay, wanted), MAX_RATE_LIMIT_WAIT_SECONDS)
                log.warning("AI call %s failed (attempt %d): %s; retrying in %.1fs", request.purpose, attempt, e, delay)
                time.sleep(delay)

    def _record(self, request: AIRequest, response: AIResponse, org_id, scan_id) -> None:
        if self.record_usage is None:
            return
        try:
            self.record_usage(
                UsageRecord(
                    purpose=request.purpose,
                    prompt_version=request.prompt_version,
                    model=response.model,
                    prompt_tokens=0 if response.cached else response.prompt_tokens,
                    completion_tokens=0 if response.cached else response.completion_tokens,
                    cached=response.cached,
                    latency_ms=response.latency_ms,
                    organization_id=org_id,
                    scan_id=scan_id,
                )
            )
        except Exception as e:  # noqa: BLE001 — accounting must never break a scan
            log.warning("Could not record AI usage: %s", e)
