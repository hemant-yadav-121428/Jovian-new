"""Re-check a stored SBOM against OSV, to find advisories published since the last scan.

The last SCA scan saved a CycloneDX SBOM (the exact set of packages and versions). New CVEs and new
malicious-package advisories appear every day. This re-asks OSV about those same packages and reports any
advisory OSV didn't list at the time of that scan — so a project learns it's newly affected without re-cloning
or re-running a full scan. (A scheduled job can call this; here it's an on-demand check.)
"""
from __future__ import annotations

import re
from urllib.parse import unquote

from jovian.sca.osv import Pkg, advisory_ids

_PURL = re.compile(r"^pkg:(?P<type>[^/]+)/(?P<rest>.+)$")


def packages_from_sbom(sbom: dict) -> list[Pkg]:
    """Extract (ecosystem, name, version) from a CycloneDX SBOM's component purls."""
    out: dict[tuple[str, str, str], Pkg] = {}
    for comp in sbom.get("components") or []:
        pkg = _from_purl(comp.get("purl") or "")
        if pkg is not None:
            out[(pkg.ecosystem, pkg.name, pkg.version)] = pkg
    return list(out.values())


def _from_purl(purl: str) -> Pkg | None:
    m = _PURL.match(purl)
    if not m:
        return None
    ptype = m.group("type").lower()
    rest = m.group("rest").split("?", 1)[0].split("#", 1)[0]
    if "@" not in rest:
        return None
    name_part, version = rest.rsplit("@", 1)
    name = unquote(name_part)
    # purl namespaces are "namespace/name"; OSV wants them joined per ecosystem.
    if ptype in ("maven",) and "/" in name:
        name = name.replace("/", ":")  # Maven group:artifact
    return Pkg(ecosystem=ptype, name=name, version=unquote(version))


def new_advisories(sbom: dict, known_ids: set[str], fetch=None) -> tuple[list[dict], list[str]]:
    """Advisories affecting the SBOM's packages that aren't in ``known_ids``.

    ``known_ids`` must be the OSV ids saved by the scan. Comparing with our findings doesn't work: they are
    keyed by CVE while OSV mostly answers with GHSA ids, so every old issue would look new.

    Returns (new, errors): each ``new`` item is {id, package, version, ecosystem, malicious, url}.
    """
    packages = packages_from_sbom(sbom)
    found, errors = advisory_ids(packages, fetch)
    new = []
    for pkg, ids in found.items():
        for advisory_id in ids:
            if advisory_id in known_ids:
                continue
            new.append({
                "id": advisory_id,
                "package": pkg.name,
                "version": pkg.version,
                "ecosystem": pkg.ecosystem,
                "malicious": advisory_id.upper().startswith("MAL-"),
                "url": f"https://osv.dev/vulnerability/{advisory_id}",
            })
    # Malicious first, then by id for stability.
    new.sort(key=lambda a: (not a["malicious"], a["id"]))
    return new, errors
