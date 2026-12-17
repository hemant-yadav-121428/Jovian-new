import threading
import time

import pytest

from jovian.ai.gateway import AIGateway, AIRequest, AIResponse, TransientAIError


class DictCache:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, ttl_seconds):
        self.data[key] = value


class FakeProvider:
    def __init__(self, replies=None, delay=0.0):
        self.replies = list(replies or [])
        self.calls = 0
        self.delay = delay
        self.active = 0
        self.max_active = 0
        self._lock = threading.Lock()

    def complete(self, request, model):
        with self._lock:
            self.calls += 1
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                time.sleep(self.delay)
            reply = self.replies.pop(0) if self.replies else '{"ok": true}'
            if isinstance(reply, Exception):
                raise reply
            return AIResponse(content=reply, model=model, prompt_tokens=10, completion_tokens=5)
        finally:
            with self._lock:
                self.active -= 1


REQ = AIRequest(purpose="test.echo", messages=[{"role": "user", "content": "hi"}], json_output=True)


def gateway(provider, **kw):
    usage = []
    gw = AIGateway(provider=provider, default_model="m-default", backoff_base_seconds=0.001,
                   record_usage=usage.append, **kw)
    return gw, usage


def test_cache_hit_skips_provider_and_records_cached_usage():
    provider = FakeProvider()
    gw, usage = gateway(provider, cache=DictCache())
    first = gw.complete(REQ)
    second = gw.complete(REQ)
    assert provider.calls == 1
    assert not first.cached and second.cached
    assert second.json() == {"ok": True}
    assert [u.cached for u in usage] == [False, True]
    assert usage[1].prompt_tokens == 0  # cached calls cost nothing


def test_cache_key_depends_on_prompt_version_and_model():
    gw, _ = gateway(FakeProvider())
    from dataclasses import replace
    assert gw.cache_key(REQ, "a") != gw.cache_key(replace(REQ, prompt_version="v2"), "a")
    assert gw.cache_key(REQ, "a") != gw.cache_key(REQ, "b")


def test_transient_errors_are_retried():
    provider = FakeProvider([TransientAIError("429"), TransientAIError("503"), '{"ok": 1}'])
    gw, usage = gateway(provider)
    assert gw.complete(REQ).json() == {"ok": 1}
    assert provider.calls == 3 and len(usage) == 1


def test_gives_up_after_max_retries():
    provider = FakeProvider([TransientAIError("x")] * 10)
    gw, usage = gateway(provider, max_retries=2)
    with pytest.raises(TransientAIError):
        gw.complete(REQ)
    assert provider.calls == 3 and usage == []


def test_malformed_json_is_retried():
    provider = FakeProvider(["not json", '{"fine": true}'])
    gw, _ = gateway(provider)
    assert gw.complete(REQ).json() == {"fine": True}


def test_non_transient_errors_propagate_immediately():
    provider = FakeProvider([ValueError("bad request")])
    gw, _ = gateway(provider)
    with pytest.raises(ValueError):
        gw.complete(REQ)
    assert provider.calls == 1


def test_concurrency_is_limited():
    provider = FakeProvider(delay=0.05)
    gw, _ = gateway(provider, max_concurrency=2)
    threads = [threading.Thread(target=gw.complete, args=(REQ,)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert provider.calls == 8
    assert provider.max_active == 2


def test_default_model_used_and_usage_failure_is_harmless():
    provider = FakeProvider()

    def broken_recorder(_):
        raise RuntimeError("db down")

    gw = AIGateway(provider=provider, default_model="m-default", record_usage=broken_recorder)
    assert gw.complete(REQ).model == "m-default"



def _provider_returning(content, finish_reason="stop", effort=None, sent=None):
    """A provider whose OpenAI client is replaced by a stub that records the call."""
    from types import SimpleNamespace

    from jovian.ai.providers import OpenAICompatibleProvider

    def create(**kwargs):
        if sent is not None:
            sent.append(kwargs)
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=content), finish_reason=finish_reason)],
            model="m",
            usage=SimpleNamespace(prompt_tokens=3, completion_tokens=2),
        )

    provider = OpenAICompatibleProvider("http://x.invalid/v1", "k", 5, reasoning_effort=effort)
    provider._client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    return provider


def test_provider_sends_reasoning_effort_only_when_set():
    from jovian.ai.gateway import AIRequest

    sent = []
    request = AIRequest(purpose="t", messages=[{"role": "user", "content": "hi"}])
    _provider_returning("{}", sent=sent).complete(request, "m")
    _provider_returning("{}", effort="low", sent=sent).complete(request, "m")
    assert "reasoning_effort" not in sent[0]
    assert sent[1]["reasoning_effort"] == "low"


def test_provider_rejects_empty_answers():
    import pytest

    from jovian.ai.gateway import AIRequest
    from jovian.ai.providers import EmptyAIResponseError

    request = AIRequest(purpose="t", messages=[{"role": "user", "content": "hi"}])
    with pytest.raises(EmptyAIResponseError, match="REASONING_EFFORT"):
        _provider_returning(None, finish_reason="length").complete(request, "m")


def test_rate_limits_wait_as_long_as_the_provider_asks(monkeypatch):
    from jovian.ai import gateway as gw_module
    from jovian.ai.gateway import AIGateway, AIRequest, AIResponse, TransientAIError

    waits = []
    monkeypatch.setattr(gw_module.time, "sleep", waits.append)

    class Provider:
        calls = 0

        def complete(self, request, model):
            Provider.calls += 1
            if Provider.calls == 1:
                raise TransientAIError("429", retry_after=37.0, rate_limited=True)
            if Provider.calls == 2:
                raise TransientAIError("429", rate_limited=True)  # no hint: long backoff anyway
            return AIResponse(content="ok", model=model)

    gw = AIGateway(provider=Provider(), default_model="m", backoff_base_seconds=0.001, max_retries=3)
    assert gw.complete(AIRequest(purpose="t", messages=[{"role": "user", "content": "x"}])).content == "ok"
    assert waits[0] == 37.0
    assert waits[1] >= gw_module.RATE_LIMIT_BASE_SECONDS  # attempt 2: at least the rate-limit base


def test_retry_after_is_read_from_header_or_google_body():
    from types import SimpleNamespace

    from jovian.ai.providers import _retry_after

    with_header = SimpleNamespace(response=SimpleNamespace(headers={"retry-after": "12"}), body=None)
    google = SimpleNamespace(response=SimpleNamespace(headers={}),
                             body=[{"error": {"details": [{"@type": "RetryInfo", "retryDelay": "41s"}]}}])
    nothing = SimpleNamespace(response=None, body=None)
    assert _retry_after(with_header) == 12.0
    assert _retry_after(google) == 41.0
    assert _retry_after(nothing) is None

