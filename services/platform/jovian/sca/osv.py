"""OSV (osv.dev) queries for dependency findings.

Two uses:
- Malicious-package detection: OSV publishes ``MAL-`` advisories for packages that were found to be
  malware (typosquats, hijacked releases, cryptominers). Trivy's CVE database doesn't carry these, so we
  ask OSV about every package in the tree and flag any that has a ``MAL-`` advisory.
- SBOM re-check: re-ask OSV about the packages in a stored SBOM to find advisories published since the
  last scan, without cloning the code again.

Best effort over HTTPS: if OSV is unreachable the scan still succeeds and the gap is recorded.
"""
from __future__ import annotations

import json
import logging
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from jovian.config import get_settings

log = logging.getLogger(__name__)

_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_BATCH = 500  # OSV accepts up to 1000 queries per batch; stay well under
_USER_AGENT = "jovian-platform"

Fetcher = Callable[[bytes], bytes]

# Trivy package "Type" -> OSV ecosystem name.
_ECOSYSTEM = {
    "npm": "npm", "yarn": "npm", "pnpm": "npm",
    "pip": "PyPI", "pipenv": "PyPI", "poetry": "PyPI", "python-pkg": "PyPI",
    "gomod": "Go", "gobinary": "Go",
    "pom": "Maven", "gradle": "Maven",
    "gem": "RubyGems", "bundler": "RubyGems",
    "cargo": "crates.io",
    "nuget": "NuGet", "dotnet-core": "NuGet",
    "composer": "Packagist",
    "pub": "Pub",
    "hex": "Hex",
    "conan": "ConanCenter",
    "swift": "SwiftURL",
    # purl types (from a CycloneDX SBOM), where they differ from Trivy's type names
    # (npm, cargo, gem, composer, pub, hex, conan already match above):
    "pypi": "PyPI", "golang": "Go", "maven": "Maven",
}


def osv_ecosystem(trivy_type: str) -> str | None:
    return _ECOSYSTEM.get((trivy_type or "").lower())


@dataclass(frozen=True)
class Pkg:
    ecosystem: str  # Trivy type, e.g. "npm"
    name: str
    version: str

    def osv_query(self) -> dict | None:
        eco = osv_ecosystem(self.ecosystem)
        if not eco or not self.name or not self.version:
            return None
        return {"package": {"ecosystem": eco, "name": self.name}, "version": self.version}


def _post(url: str, body: dict) -> bytes:
    req = urllib.request.Request(  # noqa: S310 — fixed https OSV endpoint
        url, data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": _USER_AGENT, "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 — https OSV endpoint
        return resp.read()


def advisory_ids(packages: Iterable[Pkg], fetch: Fetcher | None = None) -> tuple[dict[Pkg, list[str]], list[str]]:
    """OSV advisory ids for each package. Returns ({pkg: [ids...]}, errors)."""
    if fetch is None and not get_settings().enable_osv:
        return {}, ["OSV lookups are turned off (JOVIAN_ENABLE_OSV)"]
    fetcher = fetch or (lambda body: _post(_OSV_BATCH_URL, json.loads(body)))
    queryable = [p for p in dict.fromkeys(packages) if p.osv_query() is not None]
    out: dict[Pkg, list[str]] = {}
    errors: list[str] = []
    for i in range(0, len(queryable), _BATCH):
        chunk = queryable[i : i + _BATCH]
        body = json.dumps({"queries": [p.osv_query() for p in chunk]}).encode()
        try:
            data = json.loads(fetcher(body))
        except (OSError, ValueError) as e:
            errors.append(f"OSV batch failed: {type(e).__name__}")
            continue
        for p, res in zip(chunk, data.get("results") or [], strict=False):
            ids = [str(v.get("id")) for v in (res.get("vulns") or []) if v.get("id")]
            if ids:
                out[p] = ids
    return out, errors


def only_malicious(ids: dict[Pkg, list[str]]) -> dict[Pkg, list[str]]:
    """Packages that have an OSV ``MAL-`` (malware) advisory, with those advisory ids."""
    malicious = {p: [i for i in v if i.upper().startswith("MAL-")] for p, v in ids.items()}
    return {p: v for p, v in malicious.items() if v}
