"""DAST engine: ZAP (crawl + passive/active rules) and nuclei templates against a verified target.

Modes:
- ``passive`` (default, safe for production): crawl, ZAP passive rules, nuclei misconfig /
  exposure / tech / takeover templates only. No attack payloads.
- ``active``: adds ZAP active scan and nuclei CVE / injection templates. Only on request.
Never: DoS, fuzzing, brute force, default-credential logins, or out-of-band (interactsh) callbacks.

nuclei runs first (it needs no crawl, and a target busy from ZAP's crawl made it miss everything), then
ZAP gets the rest of the time limit. One ZAP daemon serves all scans, so the ZAP part of DAST scans
takes turns (Redis lock).
"""
import json
import logging
import re
import time
from collections import defaultdict
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import redis

from jovian.config import get_settings
from jovian.dast.exchange import build_exchange, redact_text
from jovian.dast.zap import ZapClient, ZapError, scope_regex, wait_until
from jovian.intel import enrich_findings
from jovian.models.enums import Engine, Severity
from jovian.scanners.base import FindingData, ScanContext, ScanResult, ScanTarget
from jovian.scanners.process import ToolError, run_tool
from jovian.scans.events import client as redis_client

log = logging.getLogger(__name__)

ZAP_LOCK = "jovian:dast:zap-lock"
MAX_LOCK_WAIT_SECONDS = 2 * 3600
MAX_INSTANCES = 20
# Rule numbers don't cleanly separate ZAP's active rules (which send test requests) from its passive ones.
# These are the exceptions to "active = 40000 and up", read from the pinned ZAP image's own rule lists.
_ACTIVE_BELOW_40000 = {0, 6, 7, 10045, 10047, 10048, 10058, 10104, 10106, 20015, 20017, 20018, 20019, 30001, 30002}
_PASSIVE_FROM_40000 = {50001, 50003, 90001, 90002, 90003, 90011, 90022, 90030, 90033}
MAX_EXCHANGES = 50  # cap the request/response fetches so a huge scan doesn't balloon

# Time split: nuclei gets up to this share of the scan's time limit (at least NUCLEI_MIN_SECONDS) and runs
# first; ZAP's crawl and checks get the rest. Measured: the passive template set (~3,000 templates) takes
# ~100 s against Juice Shop.
NUCLEI_SHARE = 0.4
NUCLEI_MIN_SECONDS = 150
NUCLEI_MAX_HOST_ERRORS = 500
NUCLEI_STOP_GRACE_SECONDS = 15
NUCLEI_NEVER = ["dos", "fuzz", "bruteforce", "default-login"]
NUCLEI_PASSIVE_TAGS = ["misconfig", "exposure", "tech", "takeover"]
NUCLEI_PASSIVE_EXCLUDE = ["intrusive", "rce", "sqli", "time-based-sqli", "xss", "lfi", "ssrf", "cve"]

_ZAP_RISK = {"High": Severity.HIGH, "Medium": Severity.MEDIUM, "Low": Severity.LOW, "Informational": Severity.INFO}
_NUCLEI_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
               "low": Severity.LOW, "info": Severity.INFO}
_OWASP_TAG = re.compile(r"^OWASP_(\d{4})_(A\d{2})$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


# --------------------------------------------------------------------------- parsing
def is_active_rule(plugin: object) -> bool:
    """Whether a ZAP rule only runs in an active scan."""
    if not str(plugin).isdigit():
        return False
    n = int(str(plugin))
    return n in _ACTIVE_BELOW_40000 or (n >= 40000 and n not in _PASSIVE_FROM_40000)


def passive_scan_covers(f: Any) -> bool:
    """Whether a passive scan would have reported this open website finding if it were still there."""
    if f.rule_id.startswith("zap."):
        return not is_active_rule(f.rule_id.removeprefix("zap."))
    tags = {str(t).lower() for t in (f.extra or {}).get("tags") or []}
    return bool(tags & set(NUCLEI_PASSIVE_TAGS)) and not tags & set(NUCLEI_NEVER + NUCLEI_PASSIVE_EXCLUDE)


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def _without_query(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, p.path or "/", "", ""))


def _fetch_body(url: str, headers: dict[str, str], *, limit: int = 200_000) -> str | None:
    """GET ``url`` with the scan's auth headers and return the response text (for the login check).
    Best effort: on any error returns None. The target is already an allowed/verified host; a redirect to
    any other origin is not followed, because urllib would send the login header along with it."""
    import urllib.error
    import urllib.request

    class SameOriginRedirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, r, fp, code, msg, hdrs, newurl):
            if _origin(newurl).lower() != _origin(url).lower():
                return None
            return super().redirect_request(r, fp, code, msg, hdrs, newurl)

    req = urllib.request.Request(url, headers={"User-Agent": "jovian-dast", **headers})  # noqa: S310
    try:
        with urllib.request.build_opener(SameOriginRedirects).open(req, timeout=20) as resp:
            return resp.read(limit).decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None


def parse_zap_alerts(alerts: list[dict], *, include_informational: bool = False) -> list[FindingData]:
    """ZAP alerts -> findings. Site-wide passive issues (e.g. a missing header on 300 pages)
    become ONE finding listing example URLs; injection-type issues stay per page + parameter."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for a in alerts:
        if a.get("confidence") == "False Positive":
            continue
        severity = _ZAP_RISK.get(a.get("risk", ""), Severity.LOW)
        if severity == Severity.INFO and not include_informational:
            continue
        plugin = str(a.get("pluginId", "0"))
        # ZAP passive rules (ids below 20000) describe site-wide behaviour (headers, cookies,
        # disclosure); their "param" is e.g. the header or cookie name, not an injection point.
        site_wide = plugin.isdigit() and int(plugin) < 20000 and not is_active_rule(plugin)
        if site_wide:
            key = (plugin, _origin(a.get("url", "")), "", a.get("param") or "")
        else:
            key = (plugin, _without_query(a.get("url", "")), str(a.get("method", "GET")).upper(), a.get("param") or "")
        groups[key].append(a)

    findings = []
    for (plugin, where, method, param), items in groups.items():
        a = items[0]
        cwe = str(a.get("cweid", ""))
        owasp = sorted({f"{m.group(2)}:{m.group(1)}" for t in (a.get("tags") or {}) if (m := _OWASP_TAG.match(t))})
        urls = sorted({i.get("url", "") for i in items})
        site_wide = method == ""
        # The request and response behind the scanner's report. Evidence to judge it by, not independent
        # proof: nothing has been re-tested, and the scanner can still be wrong.
        exchange = next((i["_exchange"] for i in items if i.get("_exchange")), None)
        extra: dict[str, Any] = {
            "scope": "site" if site_wide else "page",
            "confidence": a.get("confidence"),
            "attack": redact_text(a.get("attack") or "")[:500] or None,
            "instances": urls[:MAX_INSTANCES],
            "instance_count": len(urls),
            "references": [r for r in str(a.get("reference") or "").split("\n") if r.strip()][:10],
            "wasc": a.get("wascid"),
        }
        if exchange is not None:
            extra["exchange"] = exchange
        findings.append(
            FindingData(
                rule_id=f"zap.{plugin}",
                title=str(a.get("alert") or a.get("name") or f"ZAP rule {plugin}")[:500],
                severity=_ZAP_RISK.get(a.get("risk", ""), Severity.LOW),
                description=a.get("description") or None,
                cwe=[f"CWE-{cwe}"] if cwe.isdigit() and int(cwe) > 0 else [],
                owasp=owasp,
                location={
                    "kind": "url",
                    "method": "GET" if site_wide else method,
                    "url": (where + "/") if site_wide else where,
                    "parameter": param or None,
                },
                evidence=redact_text(a.get("evidence") or a.get("attack") or "")[:2000] or None,
                remediation=a.get("solution") or None,
                extra=extra,
            )
        )
    return findings


def parse_nuclei_results(
    lines: list[str], *, include_informational: bool = False
) -> tuple[list[FindingData], list[str]]:
    """nuclei JSONL -> (findings, detected technologies). Request/response bodies and curl
    commands are dropped: they can contain the auth headers used for the scan."""
    findings, tech = [], set()
    seen = set()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = r.get("info") or {}
        template = str(r.get("template-id") or "unknown")
        severity = _NUCLEI_SEV.get(str(info.get("severity", "")).lower(), Severity.MEDIUM)
        tags = info.get("tags") or []
        tags = tags.split(",") if isinstance(tags, str) else list(tags)
        if severity == Severity.INFO and "tech" in tags:
            tech.add(f"{info.get('name') or template}" + (f" ({r['matcher-name']})" if r.get("matcher-name") else ""))
            continue
        if severity == Severity.INFO and not include_informational:
            continue
        matched = str(r.get("matched-at") or r.get("host") or "")
        key = (template, r.get("matcher-name"), _without_query(matched) if "://" in matched else matched)
        if key in seen:
            continue
        seen.add(key)
        cls = info.get("classification") or {}
        cves = [c.upper() for c in (cls.get("cve-id") or []) if c and _CVE.match(c)]
        cwes = [c.upper() for c in (cls.get("cwe-id") or []) if c]
        refs = info.get("reference") or []
        findings.append(
            FindingData(
                rule_id=cves[0] if len(cves) == 1 else f"nuclei.{template}",
                identity_key=f"nuclei.{template}.{r.get('matcher-name') or ''}",
                title=str(info.get("name") or template)[:500],
                severity=severity,
                description=info.get("description") or None,
                cvss=float(cls["cvss-score"]) if cls.get("cvss-score") else None,
                cwe=cwes,
                location={"kind": "url", "method": "GET",
                          "url": _without_query(matched) if "://" in matched else matched,
                          "parameter": None},
                evidence=", ".join(map(str, r.get("extracted-results") or []))[:1000] or None,
                remediation=info.get("remediation") or None,
                extra={
                    "template": template,
                    "matcher": r.get("matcher-name"),
                    "matched_at": matched[:1000],
                    "cves": cves,
                    "tags": tags[:20],
                    "references": (refs if isinstance(refs, list) else [refs])[:10],
                },
            )
        )
    return findings, sorted(tech)


def _unseen_check(origin: str, mode: str, logged_in: bool, visited: list[str], artifacts: dict[str, Any]):
    """Why this scan can't say an open finding it didn't report is gone (None = it can)."""
    paths = {urlsplit(u).path.rstrip("/") for u in visited}

    def reason(f: Any) -> str | None:
        url = str((f.location or {}).get("url") or "")
        extra = f.extra or {}
        if "://" in url and _origin(url).lower() != origin.lower():
            return f"it is on another site than the one scanned ({origin})"
        if mode != "active" and not passive_scan_covers(f):
            return "only an active scan tests for this"
        if extra.get("authenticated") and not logged_in:
            return "it was found while logged in, and this scan wasn't"
        if not f.rule_id.startswith("zap."):
            return "nuclei ran out of time" if artifacts.get("nuclei_time_limit_reached") else None
        if extra.get("scope") == "page":
            if artifacts.get("zap_time_limit_reached"):
                return "the scan ran out of time"
            if urlsplit(url).path.rstrip("/") not in paths:
                return "the scan didn't reach that page"
        return None
    return reason


def _warnings(artifacts: dict[str, Any]) -> list[str]:
    """What the user must know to read the results correctly."""
    out = []
    if "authenticated_session_verified" in artifacts:
        verified = artifacts["authenticated_session_verified"]
        if verified is None:
            out.append("Login check: the page could not be read, so we don't know whether the scan was logged in.")
        elif not verified:
            out.append("Login check failed: the scan was probably NOT logged in, so pages behind the login "
                       "were missed.")
    if artifacts.get("zap_time_limit_reached") or artifacts.get("nuclei_time_limit_reached"):
        out.append("The scan reached its time limit, so some pages or checks may be missing. Raise the limit for full "
                   "coverage.")
    if (artifacts.get("openapi_import") or {}).get("errors"):
        out.append("The OpenAPI definition was not imported cleanly, so some API endpoints were not tested.")
    if (artifacts.get("graphql_import") or {}).get("ok") is False:
        out.append("The GraphQL schema could not be imported, so it was not tested.")
    return out


# --------------------------------------------------------------------------- scanner
class DastScanner:
    engine = Engine.DAST
    needs_source = False
    needs_verified_target = True

    def run(self, target: ScanTarget, ctx: ScanContext) -> ScanResult:
        settings = get_settings()
        cfg = target.config
        url = cfg["target"]
        origin = _origin(url)
        mode = cfg.get("mode", "passive")
        minutes = min(int(cfg.get("max_minutes") or settings.dast_default_minutes), settings.dast_max_minutes)
        include_info = bool(cfg.get("include_informational"))
        headers: dict[str, str] = dict(target.auth_headers or {})
        artifacts: dict[str, Any] = {"engine": "zap+nuclei", "mode": mode, "target": url, "max_minutes": minutes,
                                     "authenticated": bool(headers)}

        # nuclei runs first, on a fresh target: its passive checks probe fixed paths and don't need the crawl,
        # while right after ZAP's crawl a small app answers slowly enough that nuclei found nothing
        # (Juice Shop: 12 matches in ~100 s alone, 0 in 140 s after ZAP). Time nuclei doesn't use goes to ZAP.
        budget = minutes * 60
        nuclei_budget = max(NUCLEI_MIN_SECONDS, int(budget * NUCLEI_SHARE))
        ctx.progress(2, "Running nuclei templates")
        nuclei_started = time.monotonic()
        nuclei_findings, tech = self._nuclei(url, mode, headers, include_info, nuclei_budget, ctx)
        nuclei_used = time.monotonic() - nuclei_started
        # It is stopped a little before its budget, so this much time means it was cut off.
        if nuclei_used >= nuclei_budget - NUCLEI_STOP_GRACE_SECONDS:
            artifacts["nuclei_time_limit_reached"] = True
        artifacts["nuclei_seconds"] = int(nuclei_used)
        zap_seconds = int(max(60, budget - nuclei_used))
        artifacts["time_split_seconds"] = {"zap": zap_seconds, "nuclei": nuclei_budget}

        zap = ZapClient()
        lock = redis_client().lock(ZAP_LOCK, timeout=(minutes + 15) * 60)
        ctx.progress(6, "Waiting for the web scanner to be free")
        if not wait_until(lambda: lock.acquire(blocking=False), timeout=MAX_LOCK_WAIT_SECONDS,
                          check_cancelled=ctx.check_cancelled, interval=5):
            raise ToolError("The web scanner stayed busy for too long; try again later")
        # ZAP's share starts once the scanner is ours (not while queued behind another scan).
        zap_deadline = time.monotonic() + zap_seconds
        try:
            zap_findings, urls = self._zap(zap, url, origin, mode, minutes, headers, include_info, cfg, ctx, artifacts,
                                           zap_deadline)
        finally:
            for name in headers:
                zap.remove_request_header(name)
            try:
                zap.stop_all()
                zap.new_session()  # drop crawled data and alerts of this scan
            except ZapError as e:
                log.warning("ZAP cleanup failed: %s", e)
            try:
                lock.release()
            except redis.exceptions.LockError:
                pass
        artifacts["urls_crawled"] = len(urls)
        artifacts["technologies"] = tech
        artifacts["zap_findings"] = len(zap_findings)
        artifacts["nuclei_findings"] = len(nuclei_findings)

        findings = zap_findings + nuclei_findings
        ctx.progress(93, "Checking known exploitation (CISA KEV) and EPSS")
        artifacts["intel"] = enrich_findings(findings)
        logged_in = bool(headers) and artifacts.get("authenticated_session_verified", True) is True
        artifacts["authenticated"] = logged_in
        for f in findings:
            f.extra["authenticated"] = logged_in  # a later scan without a login can't show this one is gone
        return ScanResult(findings=findings, artifacts=artifacts, warnings=_warnings(artifacts),
                          keep_open=_unseen_check(origin, mode, logged_in, urls, artifacts))

    def _zap(self, zap, url, origin, mode, minutes, headers, include_info, cfg, ctx, artifacts, deadline):
        def left(cap: float) -> float:
            """Wait at most `cap` seconds, and never past ZAP's share of the time limit."""
            return max(10.0, min(cap, deadline - time.monotonic()))

        # User path patterns (e.g. "/logout.*") are anchored to the target origin.
        excludes = ["^" + re.escape(origin) + p.lstrip("^") for p in cfg.get("exclude_paths") or []]
        artifacts["zap_version"] = zap.version()
        zap.new_session()
        context = f"jovian-{ctx.scan_id}"
        context_id = zap.new_context(context, [scope_regex(origin)], excludes)
        for name, value in headers.items():
            zap.add_request_header(name, value)

        ctx.progress(8, "Crawling the site")
        try:
            zap.access(url)
        except ZapError:
            raise ToolError(f"Could not reach {url}: the target is down or unreachable from the scanner") from None

        self._import_api_defs(zap, origin, context_id, cfg, ctx, artifacts)
        self._verify_login(zap, url, headers, cfg, artifacts)

        spider_minutes = max(1, min(5, minutes // 4))
        sid = zap.spider(url, context, spider_minutes)
        wait_until(lambda: zap.spider_progress(sid) >= 100, timeout=left(spider_minutes * 60 + 60),
                   check_cancelled=ctx.check_cancelled,
                   on_tick=lambda: ctx.progress(8 + zap.spider_progress(sid) // 5, "Crawling the site"))

        if cfg.get("ajax_spider"):
            ctx.progress(30, "Crawling JavaScript pages (headless browser)")
            zap.ajax_spider(url, context, spider_minutes)
            wait_until(lambda: not zap.ajax_spider_running(), timeout=left(spider_minutes * 60 + 120),
                       check_cancelled=ctx.check_cancelled)

        ctx.progress(40, "Passive checks on crawled pages")
        wait_until(lambda: zap.passive_queue() == 0, timeout=left(300), check_cancelled=ctx.check_cancelled)

        if mode == "active":
            active_minutes = max(1, min(minutes // 2, int(left(minutes * 60) // 60)))
            ctx.progress(45, "Active testing (attack payloads, in scope only)")
            delay_ms = max(0, 1000 // get_settings().dast_rate_limit)
            aid = zap.active_scan(url, context_id, active_minutes, delay_ms=delay_ms)
            wait_until(lambda: zap.active_progress(aid) >= 100, timeout=left(active_minutes * 60 + 120),
                       check_cancelled=ctx.check_cancelled,
                       on_tick=lambda: ctx.progress(45 + zap.active_progress(aid) * 3 // 10, "Active testing"))

        if time.monotonic() >= deadline:
            artifacts["zap_time_limit_reached"] = True
        zap.stop_all()  # anything still crawling or attacking stops here
        alerts = zap.alerts(origin)
        artifacts["zap_raw_alerts"] = len(alerts)
        if mode == "active":
            artifacts["exchanges_captured"] = self._attach_exchanges(zap, alerts, set(headers))
        return parse_zap_alerts(alerts, include_informational=include_info), zap.urls(origin)

    def _import_api_defs(self, zap, origin, context_id, cfg, ctx, artifacts):
        """Feed an OpenAPI or GraphQL definition to ZAP so endpoints the crawler can't see get tested.

        Importing is not read-only: ZAP calls every operation in the definition, including POST and DELETE.
        So it only ever happens in an active scan (the API refuses it otherwise; this is the second check)."""
        if cfg.get("mode") != "active":
            return
        openapi_url = (cfg.get("openapi_url") or "").strip()
        graphql_url = (cfg.get("graphql_url") or "").strip()
        if openapi_url:
            ctx.progress(9, "Importing the OpenAPI definition")
            try:
                errors = zap.import_openapi(openapi_url, origin, context_id)
                artifacts["openapi_import"] = {"url": openapi_url, "errors": errors}
            except ZapError as e:
                log.warning("OpenAPI import failed: %s", e)
                artifacts["openapi_import"] = {"url": openapi_url, "errors": [str(e)[:300]]}
        if graphql_url:
            ctx.progress(9, "Importing the GraphQL schema")
            try:
                zap.import_graphql(graphql_url)
                artifacts["graphql_import"] = {"url": graphql_url, "ok": True}
            except ZapError as e:
                log.warning("GraphQL import failed: %s", e)
                artifacts["graphql_import"] = {"url": graphql_url, "ok": False, "error": str(e)[:300]}

    def _verify_login(self, zap, url, headers, cfg, artifacts):
        """With auth headers and a 'logged-in' indicator, confirm the session is actually valid.

        ``logged_in_regex`` is matched against the authenticated response; ``logged_out_regex`` (e.g. a
        login form marker) must be absent. A scan that thinks it's logged in but isn't wastes its time."""
        pattern = (cfg.get("logged_in_regex") or "").strip()
        out_pattern = (cfg.get("logged_out_regex") or "").strip()
        if not headers or not (pattern or out_pattern):
            return
        body = _fetch_body(url, headers)
        if body is None:
            log.warning("Login check could not read %s", url)
            artifacts["authenticated_session_verified"] = None
            return
        ok = True
        if pattern:
            ok = re.search(pattern, body, re.I) is not None
        if out_pattern and re.search(out_pattern, body, re.I):
            ok = False
        artifacts["authenticated_session_verified"] = ok
        if not ok:
            log.warning("DAST login check failed: the 'logged-in' indicator was not found on %s", url)

    def _attach_exchanges(self, zap, alerts, auth_header_names) -> int:
        """Fetch and redact the request/response behind each active-scan alert.
        Mutates ``alerts`` in place, adding ``_exchange``. Returns how many were captured."""
        captured = 0
        for a in alerts:
            if captured >= MAX_EXCHANGES:
                break
            mid = a.get("messageId")
            if not mid or not is_active_rule(a.get("pluginId", "")):
                continue
            try:
                message = zap.message(mid)
            except ZapError as e:
                log.warning("Could not fetch the exchange for alert %s: %s", a.get("pluginId"), e)
                continue
            a["_exchange"] = build_exchange(message, auth_header_names=auth_header_names)
            captured += 1
        return captured

    def _nuclei(self, url, mode, headers, include_info, timeout, ctx):
        settings = get_settings()
        out = ctx.workspace / "nuclei.jsonl"
        cmd = [
            settings.nuclei_path, "-u", url, "-t", settings.nuclei_templates_dir,
            "-jsonl", "-o", str(out), "-silent", "-nc",
            "-duc",  # never update templates/binary at scan time
            "-ni",  # no interactsh: don't send target details to a third-party callback server
            "-pt", "http",
            "-rl", str(settings.dast_rate_limit), "-c", "10", "-timeout", "10", "-retries", "1",
            # nuclei skips a host after 30 errors by default; right after ZAP's crawl a small app is slow
            # and that threshold made nuclei give up on it silently. The time limit still bounds the run.
            "-mhe", str(NUCLEI_MAX_HOST_ERRORS),
            "-omit-raw",  # requests/responses may contain the auth headers
        ]
        if mode == "active":
            cmd += ["-etags", ",".join(NUCLEI_NEVER)]
        else:
            cmd += ["-tags", ",".join(NUCLEI_PASSIVE_TAGS), "-etags", ",".join(NUCLEI_NEVER + NUCLEI_PASSIVE_EXCLUDE)]
        for name, value in headers.items():
            cmd += ["-H", f"{name}: {value}"]
        try:
            # SIGINT at the limit lets nuclei flush its buffered results file; a kill lost all of them.
            run_tool(cmd, ctx, timeout=max(30, timeout - NUCLEI_STOP_GRACE_SECONDS), name="nuclei",
                     stop_grace_seconds=NUCLEI_STOP_GRACE_SECONDS)
        except ToolError as e:
            if "timed out" not in str(e):
                raise
            log.warning("nuclei hit the scan time limit; keeping partial results")
        lines = out.read_text(encoding="utf-8").splitlines() if out.exists() else []
        out.unlink(missing_ok=True)
        return parse_nuclei_results(lines, include_informational=include_info)


def dast_available() -> bool:
    from shutil import which

    s = get_settings()
    return bool(s.zap_api_key) and which(s.nuclei_path) is not None
