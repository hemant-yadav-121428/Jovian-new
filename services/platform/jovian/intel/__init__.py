"""Threat-intel enrichment for CVE findings.

- CISA KEV: is this CVE known to be exploited in the wild (and by when must US agencies fix it)?
- FIRST EPSS: probability the CVE is exploited in the next 30 days, and its percentile.

Both are cached in Redis for ``intel_cache_seconds``. Enrichment is best effort: if a
feed is unreachable the scan still succeeds and the gap is recorded.
"""
import json
import logging
import re
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable

import redis

from jovian.config import get_settings
from jovian.scanners.base import FindingData

log = logging.getLogger(__name__)

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_EPSS_BATCH = 100
_USER_AGENT = "jovian-platform"

Fetcher = Callable[[str], bytes]


def _http_get(url: str) -> bytes:
    if not url.startswith("https://"):
        raise ValueError(f"Refusing non-https feed URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 — https checked above
        return resp.read()


def _cache() -> redis.Redis | None:
    try:
        r = redis.Redis.from_url(get_settings().redis_url, socket_timeout=5)
        r.ping()
        return r
    except redis.RedisError:
        return None


# --------------------------------------------------------------------------- CISA KEV
def kev_catalog(fetch: Fetcher = _http_get) -> dict[str, dict]:
    """CVE id -> KEV entry. Cached as one document."""
    settings = get_settings()
    cache, key = _cache(), "jovian:intel:kev"
    if cache is not None and (hit := cache.get(key)):
        return json.loads(hit)
    data = json.loads(fetch(settings.kev_feed_url))
    catalog = {
        v["cveID"]: {
            "date_added": v.get("dateAdded"),
            "due_date": v.get("dueDate"),
            "ransomware": v.get("knownRansomwareCampaignUse"),
            "name": v.get("vulnerabilityName"),
        }
        for v in data.get("vulnerabilities", [])
        if v.get("cveID")
    }
    if cache is not None:
        cache.set(key, json.dumps(catalog), ex=settings.intel_cache_seconds)
    return catalog


# --------------------------------------------------------------------------- FIRST EPSS
def epss_scores(cves: Iterable[str], fetch: Fetcher = _http_get) -> dict[str, dict]:
    """CVE id -> {"epss": float, "percentile": float, "date": str}. Cached per CVE."""
    settings = get_settings()
    cache = _cache()
    wanted = sorted({c for c in cves if _CVE.match(c)})
    out: dict[str, dict] = {}
    missing = []
    for cve in wanted:
        hit = cache.get(f"jovian:intel:epss:{cve}") if cache is not None else None
        if hit is None:
            missing.append(cve)
        elif hit != b"null":
            out[cve] = json.loads(hit)
    for i in range(0, len(missing), _EPSS_BATCH):
        batch = missing[i : i + _EPSS_BATCH]
        url = f"{settings.epss_api_url}?{urllib.parse.urlencode({'cve': ','.join(batch), 'limit': len(batch)})}"
        rows = json.loads(fetch(url)).get("data", [])
        got = {
            r["cve"]: {"epss": float(r["epss"]), "percentile": float(r["percentile"]), "date": r.get("date")}
            for r in rows
            if r.get("cve")
        }
        out.update(got)
        if cache is not None:
            pipe = cache.pipeline()
            for cve in batch:  # remember misses too, so unscored CVEs aren't re-queried every scan
                value = json.dumps(got[cve]) if cve in got else "null"
                pipe.set(f"jovian:intel:epss:{cve}", value, ex=settings.intel_cache_seconds)
            pipe.execute()
    return out


# --------------------------------------------------------------------------- enrichment
def enrich_findings(findings: list[FindingData], fetch: Fetcher = _http_get) -> dict:
    """Add ``extra["kev"]``/``extra["epss"]`` to CVE findings. Returns stats for scan artifacts."""
    stats: dict = {"cves": 0, "kev_matches": 0, "epss_scored": 0, "errors": []}
    if not get_settings().enable_intel:
        stats["skipped"] = "disabled"
        return stats
    cves = {f.rule_id for f in findings if _CVE.match(f.rule_id)}
    stats["cves"] = len(cves)
    if not cves:
        return stats

    kev: dict[str, dict] = {}
    epss: dict[str, dict] = {}
    try:
        kev = kev_catalog(fetch)
    except Exception as e:  # noqa: BLE001 — feed problems must not fail the scan
        log.warning("CISA KEV unavailable: %s", e)
        stats["errors"].append(f"kev: {e}")
    try:
        epss = epss_scores(cves, fetch)
    except Exception as e:  # noqa: BLE001
        log.warning("EPSS unavailable: %s", e)
        stats["errors"].append(f"epss: {e}")

    for f in findings:
        if f.rule_id not in cves:
            continue  # KEV/EPSS only cover CVEs; for other ids we simply don't know
        if f.rule_id in kev:
            f.extra["kev"] = True
            f.extra["kev_details"] = kev[f.rule_id]
        elif kev:
            f.extra["kev"] = False
        if f.rule_id in epss:
            f.extra["epss"] = epss[f.rule_id]["epss"]
            f.extra["epss_percentile"] = epss[f.rule_id]["percentile"]
    stats["kev_matches"] = len(cves & kev.keys())
    stats["epss_scored"] = len(cves & epss.keys())
    return stats
