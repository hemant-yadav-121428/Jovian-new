"""Stable finding fingerprints, used to recognise the same issue across scans.

Line numbers and package versions are deliberately excluded: code moving down a
file is the same issue, and an upgraded package that still has the vulnerability
is the same issue (one that disappears after upgrading is reported as fixed).
"""
import hashlib
import json
import re
from urllib.parse import parse_qsl, urlsplit

from jovian.models.enums import Engine
from jovian.scanners.base import FindingData

_WS = re.compile(r"\s+")


def _norm_path(path: str) -> str:
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def _norm_snippet(snippet: str) -> str:
    # Ignore all whitespace so reformatting (e.g. an auto-formatter) doesn't create a "new" finding.
    return _WS.sub("", snippet)


def _location_identity(loc: dict) -> dict:
    kind = loc.get("kind")
    if kind == "file":
        return {"kind": "file", "path": _norm_path(str(loc.get("path", "")))}
    if kind == "url":
        parts = urlsplit(str(loc.get("url", "")))
        param_names = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
        return {
            "kind": "url",
            "method": str(loc.get("method", "GET")).upper(),
            "origin": f"{parts.scheme}://{parts.netloc}".lower(),
            "path": parts.path or "/",
            "query_params": param_names,
            "parameter": loc.get("parameter"),
        }
    if kind == "package":
        identity = {
            "kind": "package",
            "ecosystem": str(loc.get("ecosystem", "")).lower(),
            "name": str(loc.get("name", "")).lower(),
        }
        if loc.get("manifest"):
            # Same package in two lockfiles of a monorepo = two deployables, two findings.
            identity["manifest"] = _norm_path(str(loc["manifest"]))
        return identity
    if kind == "component":
        return {"kind": "component", "name": str(loc.get("name", "")).strip().lower()}
    return {"kind": kind or "unknown", **{k: loc[k] for k in sorted(loc) if k != "kind"}}


def fingerprint(engine: Engine, finding: FindingData) -> str:
    identity: dict = {
        "engine": engine.value,
        "rule": finding.identity_key or finding.rule_id,
        "location": _location_identity(finding.location),
    }
    if finding.location.get("kind") == "file":
        if finding.snippet:
            identity["snippet"] = _norm_snippet(finding.snippet)
        else:
            # Without a snippet, the line is the only way to tell two hits in one file apart.
            identity["line"] = finding.location.get("line_start")
    payload = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()
