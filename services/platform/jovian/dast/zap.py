"""Minimal client for the ZAP daemon's JSON API (only what DAST needs)."""
import http.client
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from jovian.config import get_settings


class ZapError(RuntimeError):
    pass


class ZapClient:
    def __init__(self, base_url: str | None = None, api_key: str | None = None, timeout: float = 60):
        settings = get_settings()
        self.base = (base_url or settings.zap_url).rstrip("/")
        self.key = api_key if api_key is not None else settings.zap_api_key
        self.timeout = timeout

    # Read-only ("view") calls are safe to repeat: a busy ZAP sometimes cuts a large response short.
    VIEW_ATTEMPTS = 3
    RETRY_DELAY_SECONDS = 2.0

    def call(self, component: str, kind: str, name: str, **params) -> dict:
        query = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        url = f"{self.base}/JSON/{component}/{kind}/{name}/?{query}"
        attempts = self.VIEW_ATTEMPTS if kind == "view" else 1
        for attempt in range(1, attempts + 1):
            req = urllib.request.Request(url, headers={"X-ZAP-API-Key": self.key or ""})  # noqa: S310 — internal ZAP URL
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 — internal ZAP URL
                    return json.loads(resp.read() or b"{}")
            except urllib.error.HTTPError as e:
                body = e.read().decode(errors="replace")[:300]
                raise ZapError(f"ZAP {component}.{name} failed: HTTP {e.code} {body}") from None
            except (http.client.IncompleteRead, json.JSONDecodeError) as e:
                problem = f"ZAP {component}.{name} sent an incomplete response ({type(e).__name__})"
            except (urllib.error.URLError, OSError, http.client.HTTPException) as e:
                problem = f"ZAP is unreachable at {self.base}: {e}"
            if attempt == attempts:
                raise ZapError(problem + (f" after {attempts} attempts" if attempts > 1 else ""))
            time.sleep(self.RETRY_DELAY_SECONDS * attempt)
        raise AssertionError("unreachable")

    # --------------------------------------------------------------- setup
    def version(self) -> str:
        return self.call("core", "view", "version").get("version", "?")

    def new_session(self) -> None:
        self.call("core", "action", "newSession", overwrite="true")

    def new_context(self, name: str, include: list[str], exclude: list[str]) -> str:
        cid = self.call("context", "action", "newContext", contextName=name)["contextId"]
        for regex in include:
            self.call("context", "action", "includeInContext", contextName=name, regex=regex)
        for regex in exclude:
            self.call("context", "action", "excludeFromContext", contextName=name, regex=regex)
        return str(cid)

    def add_request_header(self, header: str, value: str) -> None:
        self.call("replacer", "action", "addRule", description=f"jovian-auth-{header}", enabled="true",
                  matchType="REQ_HEADER", matchRegex="false", matchString=header, replacement=value)

    def remove_request_header(self, header: str) -> None:
        try:
            self.call("replacer", "action", "removeRule", description=f"jovian-auth-{header}")
        except ZapError:
            pass

    def access(self, url: str) -> None:
        self.call("core", "action", "accessUrl", url=url, followRedirects="true")

    # --------------------------------------------------------------- crawling
    def spider(self, url: str, context: str, max_minutes: int, max_depth: int = 5) -> str:
        self.call("spider", "action", "setOptionMaxDuration", Integer=str(max_minutes))
        self.call("spider", "action", "setOptionMaxDepth", Integer=str(max_depth))
        return str(self.call("spider", "action", "scan", url=url, contextName=context, recurse="true",
                             subtreeOnly="false")["scan"])

    def spider_progress(self, scan_id: str) -> int:
        return int(self.call("spider", "view", "status", scanId=scan_id)["status"])

    def ajax_spider(self, url: str, context: str, max_minutes: int) -> None:
        self.call("ajaxSpider", "action", "setOptionMaxDuration", Integer=str(max_minutes))
        self.call("ajaxSpider", "action", "setOptionBrowserId", String="firefox-headless")
        self.call("ajaxSpider", "action", "scan", url=url, contextName=context, inScope="true")

    def ajax_spider_running(self) -> bool:
        return self.call("ajaxSpider", "view", "status").get("status") == "running"

    def stop_ajax_spider(self) -> None:
        self.call("ajaxSpider", "action", "stop")

    def passive_queue(self) -> int:
        return int(self.call("pscan", "view", "recordsToScan")["recordsToScan"])

    # --------------------------------------------------------------- active scan
    def active_scan(self, url: str, context_id: str, max_minutes: int, delay_ms: int, threads: int = 2) -> str:
        self.call("ascan", "action", "setOptionMaxScanDurationInMins", Integer=str(max_minutes))
        self.call("ascan", "action", "setOptionDelayInMs", Integer=str(delay_ms))
        self.call("ascan", "action", "setOptionThreadPerHost", Integer=str(threads))
        return str(self.call("ascan", "action", "scan", url=url, recurse="true", inScopeOnly="true",
                             contextId=context_id)["scan"])

    def active_progress(self, scan_id: str) -> int:
        return int(self.call("ascan", "view", "status", scanId=scan_id)["status"])

    def stop_all(self) -> None:
        for component in ("spider", "ascan"):
            try:
                self.call(component, "action", "stopAllScans")
            except ZapError:
                pass
        try:
            self.stop_ajax_spider()
        except ZapError:
            pass

    # --------------------------------------------------------------- API definitions
    def import_openapi(self, url: str, target: str, context_id: str) -> list[str]:
        """Import an OpenAPI/Swagger definition so its endpoints get crawled and tested.
        Returns any import errors (best effort: a bad spec shouldn't fail the whole scan)."""
        r = self.call("openapi", "action", "importUrl", url=url, hostOverride=target, contextId=context_id)
        errors = r.get("importErrors") or r.get("errors") or []
        return [str(e)[:300] for e in (errors if isinstance(errors, list) else [errors])][:20]

    def import_graphql(self, endpoint: str) -> None:
        """Point ZAP's GraphQL add-on at an endpoint so its schema is introspected and queried."""
        self.call("graphql", "action", "importUrl", endurl=endpoint)

    # --------------------------------------------------------------- results
    def message(self, message_id: str) -> dict:
        """The full HTTP request/response ZAP recorded for an alert (used as proof of a finding)."""
        return self.call("core", "view", "message", id=str(message_id)).get("message", {})

    def urls(self, base: str) -> list[str]:
        return list(self.call("core", "view", "urls", baseurl=base).get("urls", []))

    def alerts(self, base: str, page: int = 100) -> list[dict]:  # ~120 KB per page; 500 was ~600 KB
        out, start = [], 0
        while True:
            batch = self.call(
                "core", "view", "alerts", baseurl=base, start=str(start), count=str(page)
            ).get("alerts", [])
            out.extend(batch)
            if len(batch) < page:
                return out
            start += page


def wait_until(done: Callable[[], bool], *, timeout: float, check_cancelled: Callable[[], None],
               on_tick: Callable[[], None] | None = None, interval: float = 3) -> bool:
    """Poll ``done`` until true or timeout. Returns False on timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        check_cancelled()
        if done():
            return True
        if on_tick:
            on_tick()
        time.sleep(interval)
    return False


def scope_regex(origin: str) -> str:
    return "^" + re.escape(origin) + "(/.*)?$"
