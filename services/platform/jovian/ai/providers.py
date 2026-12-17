"""Concrete providers, caches and the default gateway wiring."""
import logging
import re
from functools import lru_cache

import redis

from jovian.ai.gateway import AIGateway, AIRequest, AIResponse, TransientAIError, UsageRecord
from jovian.config import get_settings
from jovian.db import SessionLocal
from jovian.models import AIUsage

log = logging.getLogger(__name__)


def _retry_after(err) -> float | None:
    """How long a rate-limited provider asked us to wait: Retry-After header, or Google's retryDelay."""
    response = getattr(err, "response", None)
    header = response.headers.get("retry-after") if response is not None else None
    if header:
        try:
            return float(header)
        except ValueError:
            pass
    match = re.search(r"retryDelay['\"]?\s*[:=]\s*['\"]?(\d+(?:\.\d+)?)s", str(getattr(err, "body", "") or err))
    return float(match.group(1)) if match else None


class EmptyAIResponseError(RuntimeError):
    """The model returned no answer (typically: it spent the whole token budget thinking)."""


class OpenAICompatibleProvider:
    """Works with any OpenAI-compatible chat completions endpoint."""

    def __init__(self, base_url: str, api_key: str, timeout: float, reasoning_effort: str | None = None) -> None:
        import openai

        self._openai = openai
        self._reasoning_effort = reasoning_effort
        self._client = openai.OpenAI(base_url=base_url, api_key=api_key, timeout=timeout, max_retries=0)

    def complete(self, request: AIRequest, model: str) -> AIResponse:
        kwargs = {
            "model": model,
            "messages": request.messages,
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        if request.json_output:
            kwargs["response_format"] = {"type": "json_object"}
        if self._reasoning_effort:
            kwargs["reasoning_effort"] = self._reasoning_effort
        try:
            resp = self._client.chat.completions.create(**kwargs)
        except self._openai.RateLimitError as e:
            raise TransientAIError(str(e), retry_after=_retry_after(e), rate_limited=True) from e
        except (self._openai.APITimeoutError, self._openai.APIConnectionError) as e:
            raise TransientAIError(str(e)) from e
        except self._openai.APIStatusError as e:
            if e.status_code >= 500:
                raise TransientAIError(str(e)) from e
            raise
        usage = getattr(resp, "usage", None)
        choice = resp.choices[0]
        if not (choice.message.content or "").strip():
            raise EmptyAIResponseError(
                f"{model} returned an empty answer (finish reason: {choice.finish_reason}). If it is a thinking "
                "model, set JOVIAN_AI_REASONING_EFFORT=low or allow more tokens."
            )
        return AIResponse(
            content=choice.message.content,
            model=getattr(resp, "model", model) or model,
            prompt_tokens=getattr(usage, "prompt_tokens", 0) or 0,
            completion_tokens=getattr(usage, "completion_tokens", 0) or 0,
        )


class RedisCache:
    def __init__(self, url: str) -> None:
        self._r = redis.Redis.from_url(url, socket_timeout=5)

    def get(self, key: str) -> str | None:
        try:
            value = self._r.get(key)
        except redis.RedisError as e:
            log.warning("AI cache read failed: %s", e)
            return None
        return value.decode() if value is not None else None

    def set(self, key: str, value: str, ttl_seconds: int) -> None:
        try:
            self._r.set(key, value, ex=ttl_seconds)
        except redis.RedisError as e:
            log.warning("AI cache write failed: %s", e)


def record_usage_in_db(rec: UsageRecord) -> None:
    with SessionLocal() as db:
        db.add(
            AIUsage(
                organization_id=rec.organization_id,
                scan_id=rec.scan_id,
                purpose=rec.purpose,
                prompt_version=rec.prompt_version,
                model=rec.model,
                prompt_tokens=rec.prompt_tokens,
                completion_tokens=rec.completion_tokens,
                cached=rec.cached,
                latency_ms=rec.latency_ms,
            )
        )
        db.commit()


@lru_cache
def get_gateway() -> AIGateway:
    s = get_settings()
    if not s.ai_api_key:
        raise RuntimeError("JOVIAN_AI_API_KEY is not set")
    return AIGateway(
        provider=OpenAICompatibleProvider(s.ai_base_url, s.ai_api_key, s.ai_timeout_seconds, s.ai_reasoning_effort),
        default_model=s.ai_default_model,
        cache=RedisCache(s.redis_url),
        cache_ttl_seconds=s.ai_cache_ttl_seconds,
        max_concurrency=s.ai_max_concurrency,
        max_retries=s.ai_max_retries,
        record_usage=record_usage_in_db,
    )
