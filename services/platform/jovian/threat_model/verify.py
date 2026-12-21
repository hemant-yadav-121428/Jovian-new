"""Close the loop: compare the threat model with what the scans found and with facts we can check.

- Each open threat gets a state. "tested, nothing found" is only used when a scan able to see that kind of issue
  has succeeded, and it never means the threat is impossible. The link is by kind of issue (CWE) within the
  project: we don't claim a finding sits in the exact component the threat names.
- Statements in the model (technologies, encrypted flows) are compared with the SBOM and the scanned address.

Pure functions over rows; computed when asked, so nothing goes stale.
"""
import re
from collections.abc import Iterable
from typing import Any

from jovian.findings.display import where
from jovian.threat_model.guidance import ASVS, ASVS_VERSION, GUIDANCE

FOUND, SUSPECTED, NOT_FOUND, NOT_TESTED, MANUAL = "found", "suspected", "not_found", "not_tested", "manual"
_ORDER = {FOUND: 0, SUSPECTED: 1, NOT_TESTED: 2, MANUAL: 3, NOT_FOUND: 4}
MAX_EVIDENCE = 5
_CWE = re.compile(r"CWE-(\d+)", re.I)


def _cwes(f: Any) -> set[int]:
    return {int(n) for c in f.cwe or [] for n in _CWE.findall(str(c))}


def scans_done(scans: Iterable[Any]) -> set[str]:
    """Which kinds of scan have succeeded: engine names, plus "dast_active" for an active website scan."""
    done = set()
    for s in scans:
        if s.status.value == "succeeded":
            done.add(s.engine.value)
            if s.engine.value == "dast" and (s.config or {}).get("mode") == "active":
                done.add("dast_active")
    return done


def _is_evidence(f: Any, threat_type: str) -> bool:
    extra = f.extra or {}
    if (extra.get("ai_triage") or {}).get("verdict") == "false_positive":
        return False
    engine = f.engine.value
    if threat_type == "supply-chain-compromise":
        return engine == "sca" and extra.get("kind") != "license"
    # A library's own CVE is a different flaw from the app's, whatever its CWE.
    return engine in ("sast", "dast", "logic") and bool(_cwes(f) & GUIDANCE[threat_type].cwes)


def check_threats(threats: Iterable[Any], findings: Iterable[Any], done: set[str]) -> list[dict]:
    findings = list(findings)
    out = []
    for t in threats:
        kind = (t.extra or {}).get("threat_type")
        if kind not in GUIDANCE:
            continue
        g = GUIDANCE[kind]
        evidence = [f for f in findings if _is_evidence(f, kind)]
        # Firm evidence first, then by severity.
        evidence.sort(key=lambda f: (bool((f.extra or {}).get("suspected")),
                                     -["info", "low", "medium", "high", "critical"].index(f.severity.value)))
        if any(not (f.extra or {}).get("suspected") for f in evidence):
            state = FOUND
        elif evidence:
            state = SUSPECTED
        elif not g.seen_by:
            state = MANUAL
        else:
            state = NOT_FOUND if g.seen_by & done else NOT_TESTED
        out.append({
            "id": str(t.id), "title": t.title, "threat_type": kind, "severity": t.severity.value, "state": state,
            "evidence": [{"id": str(f.id), "title": f.title, "engine": f.engine.value, "where": where(f),
                          "suspected": bool((f.extra or {}).get("suspected"))} for f in evidence[:MAX_EVIDENCE]],
            "evidence_count": len(evidence),
            "tested_by": sorted(g.seen_by & done), "could_be_tested_by": sorted(g.seen_by - done),
            "requirements": [{"id": r, "level": ASVS[r][0], "text": ASVS[r][1]} for r in g.asvs],
            "test": g.test,
        })
    severity = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    out.sort(key=lambda r: (_ORDER[r["state"]], severity[r["severity"]], r["title"]))
    return out


# --------------------------------------------------------------------------- facts
# Technology as people name it -> packages that show it is used. Data stores are looked up both ways.
_TECH = {
    "express": {"express"}, "react": {"react"}, "angular": {"@angular/core", "angular"}, "vue": {"vue"},
    "next.js": {"next"}, "nestjs": {"@nestjs/core"}, "django": {"django"}, "flask": {"flask"},
    "fastapi": {"fastapi"}, "spring boot": {"org.springframework.boot:spring-boot"}, "rails": {"rails"},
    "laravel": {"laravel/framework"},
}
_STORES = {
    "mongodb": {"mongodb", "mongoose", "pymongo", "motor"},
    "postgresql": {"pg", "psycopg", "psycopg2", "psycopg2-binary", "asyncpg", "org.postgresql:postgresql"},
    "mysql": {"mysql", "mysql2", "pymysql", "mysqlclient"}, "redis": {"redis", "ioredis"},
    "sqlite": {"sqlite3", "better-sqlite3"},
}
_ALIASES = {"postgresql": ("postgresql", "postgres"), "mongodb": ("mongodb", "mongo"), "mysql": ("mysql", "mariadb"),
            "next.js": ("next.js", "nextjs"), "nestjs": ("nestjs", "nest.js"), "vue": ("vue",)}


def _sbom_versions(sbom: dict) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for c in sbom.get("components") or []:
        name = str(c.get("name") or "").lower()
        group = str(c.get("group") or "").lower()
        for key in {name, f"{group}/{name}" if group else name, f"{group}:{name}" if group else name}:
            out.setdefault(key, set()).add(str(c.get("version") or ""))
    return out


def _mentions(text: str, tech: str) -> re.Match | None:
    names = "|".join(re.escape(a) for a in _ALIASES.get(tech, (tech,)))
    return re.search(rf"(?<![\w.-])(?:{names})(?:\.js)?(?![\w-])\s*v?(\d+)?", text, re.I)


def check_facts(model: dict, sbom: dict | None, target_url: str | None) -> list[dict]:
    """Statements in the model that can be checked. ``result``: confirmed | mismatch | missing."""
    facts: list[dict] = []
    components = model.get("components") or []
    if sbom:
        have = _sbom_versions(sbom)
        for c in components:
            text = c.get("technology") or ""
            for tech, packages in {**_TECH, **_STORES}.items():
                m = _mentions(text, tech)
                if not m:
                    continue
                used = {p: have[p] for p in packages if p in have}
                if not used:
                    # A store can be used without a driver we know, so say what was looked for, not "wrong".
                    facts.append({"result": "mismatch", "element": c["id"], "source": "SBOM",
                                  "text": f"The model says {c['name']} uses {text}, but the dependency list has "
                                          f"none of: {', '.join(sorted(packages))}."})
                    continue
                name, versions = next(iter(sorted(used.items())))
                shown = ", ".join(sorted(v for v in versions if v)) or "unknown version"
                majors = {v.lstrip("v").split(".")[0] for v in versions if v}
                # A driver's version isn't the database's version; only compare for frameworks.
                if tech in _TECH and m.group(1) and majors and m.group(1) not in majors:
                    facts.append({"result": "mismatch", "element": c["id"], "source": "SBOM",
                                  "text": f"The model says {text}, but the dependency list has {name} {shown}."})
                else:
                    facts.append({"result": "confirmed", "element": c["id"], "source": "SBOM",
                                  "text": f"{c['name']}: {text} (dependency {name} {shown})."})
        everything = " ".join(f"{c.get('name', '')} {c.get('technology') or ''} {c.get('description') or ''}"
                              for c in components)
        for store, packages in _STORES.items():
            used = sorted(p for p in packages if p in have)
            if used and not _mentions(everything, store):
                facts.append({"result": "missing", "element": None, "source": "SBOM",
                              "text": f"The dependency list has {', '.join(used)}, but the model has no {store} "
                                      "component. Add it if the app really uses it."})
    if target_url and target_url.startswith(("http://", "https://")):
        https = target_url.startswith("https://")
        kinds = {c["id"]: c.get("type") for c in components}
        for f in model.get("flows") or []:
            if kinds.get(f.get("source")) != "user" or kinds.get(f.get("target")) not in ("web_app", "api"):
                continue
            claim = f.get("encrypted")
            says = f"\"{f['label']}\" is {'' if claim else 'not '}encrypted"
            seen = f"the scanned address uses {'https' if https else 'http'}://"
            if claim is None:
                facts.append({"result": "missing", "element": f["id"], "source": "Website scan",
                              "text": f"The model doesn't say whether \"{f['label']}\" is encrypted; {seen}."})
            elif claim != https:
                facts.append({"result": "mismatch", "element": f["id"], "source": "Website scan",
                              "text": f"The model says {says}, but {seen}."})
            else:
                facts.append({"result": "confirmed", "element": f["id"], "source": "Website scan",
                              "text": f"{says}: {seen}."})
    order = {"mismatch": 0, "missing": 1, "confirmed": 2}
    facts.sort(key=lambda x: (order[x["result"]], x["text"]))
    return facts


# --------------------------------------------------------------------------- test plan
STATE_TEXT = {
    FOUND: "Issue of this kind found", SUSPECTED: "Suspected by the logic review", NOT_TESTED: "Not tested yet",
    MANUAL: "Needs a person: no scan can see this", NOT_FOUND: "Tested, nothing found (not a guarantee)",
}


def _md(text: str) -> str:
    """Titles come from the AI and from scanned code: keep them from becoming markup in the exported file."""
    text = " ".join(str(text).split()).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|#])", r"\\\1", text)


def test_plan(project: str, checks: list[dict]) -> str:
    lines = [f"# Security test plan: {_md(project)}", "",
             f"From the threat model. Requirement ids: OWASP ASVS {ASVS_VERSION}. Run these on a test environment.", ""]
    for n, c in enumerate(checks, 1):
        lines += [f"## {n}. {_md(c['title'])} ({c['severity']})", "", f"State: {STATE_TEXT[c['state']]}", "",
                  f"- [ ] Test: {c['test']}"]
        lines += [f"- [ ] {r['id']} (level {r['level']}): {r['text']}" for r in c["requirements"]]
        lines += [f"- Evidence: {_md(e['title'])} at {_md(e['where'])}{' (suspected)' if e['suspected'] else ''}"
                  for e in c["evidence"]]
        lines.append("")
    return "\n".join(lines)


test_plan.__test__ = False  # not a pytest test
