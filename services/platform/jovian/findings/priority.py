"""One "fix these first" list across the four engines.

Each open finding gets a 0-100 score built from plain reasons (severity, known exploitation, exploit
likelihood, confidence, where it is, and whether another engine backs it up). Findings that are one piece
of work become one issue:

- dependency CVEs in the same package@version  -> "upgrade <package>"
- the same code rule in the same file           -> one code fix
- the same website check on several URLs        -> one configuration fix
- a code finding plus a website finding of the same kind on a matching route -> one issue, confirmed on
  the running app
- a dependency CVE plus nuclei detecting that CVE on the running app        -> one issue, confirmed

Threat-model threats are design-level: they are boosted when a scanner found the same kind of issue and
marked down when nothing backs them, but never merged into scanner findings.

Pure functions over finding rows (anything with the ``Finding`` attributes), computed when asked: the
ranking depends on the whole project, so storing it per finding would go stale after every scan.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from jovian.findings.display import where as where_of

SEVERITY_BASE = {"critical": 60, "high": 45, "medium": 28, "low": 12, "info": 3}
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

# CWE -> family, so engines that name the same weakness differently still meet.
_FAMILIES: dict[str, set[str]] = {
    "sql-injection": {"89", "564"},
    "nosql-injection": {"943"},
    "command-injection": {"77", "78"},
    "code-injection": {"94", "95", "96"},
    "xss": {"79", "80", "83", "87"},
    "path-traversal": {"22", "23", "35", "36", "73"},
    "open-redirect": {"601"},
    "ssrf": {"918"},
    "xxe": {"611", "776"},
    "deserialization": {"502"},
    "csrf": {"352"},
    "hardcoded-secret": {"798", "259", "321"},
    "weak-crypto": {"326", "327", "328", "330", "338", "916"},
    "access-control": {"284", "285", "639", "862", "863", "915"},
    "authentication": {"287", "307", "384", "521", "522", "613"},
    "information-disclosure": {"200", "209", "497", "532", "538", "548"},
    "cleartext-transport": {"319", "614"},
    "redos": {"1333", "400"},
    "log-injection": {"117"},
}
CWE_FAMILY = {cwe: fam for fam, cwes in _FAMILIES.items() for cwe in cwes}
# CWE-74 ("injection") is what threat models often use: it matches any injection family.
_INJECTION = {"sql-injection", "nosql-injection", "command-injection", "code-injection", "xss", "log-injection"}
FAMILY_LABEL = {
    "sql-injection": "SQL injection", "nosql-injection": "NoSQL injection", "command-injection": "command injection",
    "code-injection": "code injection", "xss": "cross-site scripting", "path-traversal": "path traversal",
    "open-redirect": "open redirect", "ssrf": "server-side request forgery", "xxe": "XML external entities",
    "deserialization": "unsafe deserialization", "csrf": "cross-site request forgery",
    "hardcoded-secret": "hard-coded secrets", "weak-crypto": "weak cryptography", "access-control": "access control",
    "authentication": "authentication", "information-disclosure": "information disclosure",
    "cleartext-transport": "cleartext transport", "redos": "regular-expression DoS", "log-injection": "log injection",
}
# Families where a code finding and a website finding on a matching route are very likely the same bug.
_CONFIRMABLE = _INJECTION | {"path-traversal", "open-redirect", "ssrf", "xxe"}

_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|fixtures?|examples?|samples?|e2e|mocks?|testdata|cypress)/"
    r"|\.(test|spec)\.[a-z]+$|(^|/)test_[^/]+\.py$|_test\.(go|py)$",
    re.I,
)
_THIRD_PARTY_PATH = re.compile(
    r"(^|/)(vendor|third[_-]?party|bower_components|node_modules)/|\.min\.js$"
    r"|(^|/)(static|public|assets|js|lib)/([^/]+/)*(jquery|bootstrap|materialize|angular|react|vue|lodash|moment"
    r"|d3|chart|popper|underscore|backbone|ember|knockout|highlight|prism|codemirror|ace)[^/]*\.js$",
    re.I,
)
_CWE_NUM = re.compile(r"CWE-(\d+)", re.I)
# URL path segments too generic to tie a website finding to a source file.
_GENERIC_SEGMENTS = {"api", "rest", "rpc", "v1", "v2", "v3", "index", "html", "app", "www", "static", "public",
                     "assets", "page", "pages", "view", "views", "home", "main", "default", "graphql"}


@dataclass
class Reason:
    text: str
    points: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {"text": self.text, "effect": "up" if self.points > 0 else "down" if self.points < 0 else "info"}


@dataclass
class Scored:
    finding: Any
    score: int
    reasons: list[Reason]
    families: set[str]


@dataclass
class Issue:
    """One piece of work: a primary finding plus the findings fixed or confirmed along with it."""

    primary: Scored
    members: list[Scored]
    reasons: list[Reason] = field(default_factory=list)
    title: str = ""
    action: str | None = None
    score: int = 0

    @property
    def engines(self) -> list[str]:
        order = ["sast", "logic", "sca", "dast", "threat_model", "demo"]
        found = {_engine(m.finding) for m in self.members}
        return [e for e in order if e in found]

    def as_dict(self) -> dict[str, Any]:
        f = self.primary.finding
        return {
            "id": str(f.id),
            "title": self.title or f.title,
            "action": self.action,
            "score": self.score,
            "severity": _sev(f),
            "engines": self.engines,
            "where": where_of(f),
            "locations": sorted({where_of(m.finding) for m in self.members})[:20],
            "count": len(self.members),
            "kev": any(m.finding.extra.get("kev") is True for m in self.members),
            "reasons": [r.as_dict() for r in self.reasons],
            "finding_ids": [str(m.finding.id) for m in self.members],
        }


# --------------------------------------------------------------------------- helpers
def _engine(f) -> str:
    return getattr(f.engine, "value", f.engine)


def _sev(f) -> str:
    return getattr(f.severity, "value", f.severity)


def cwe_numbers(f) -> set[str]:
    nums = set()
    for c in f.cwe or []:
        nums.update(_CWE_NUM.findall(str(c)))
    return nums


def families(f) -> set[str]:
    nums = cwe_numbers(f)
    fams = {CWE_FAMILY[n] for n in nums if n in CWE_FAMILY}
    if "74" in nums:
        fams |= _INJECTION
    return fams


def _path(f) -> str:
    return str((f.location or {}).get("path") or "")


def _url_path(f) -> str:
    url = str((f.location or {}).get("url") or "")
    return re.sub(r"^[a-z]+://[^/]+", "", url, flags=re.I).split("?")[0]


def _route_tokens(url_path: str) -> set[str]:
    return {s.lower() for s in re.split(r"[/._-]+", url_path)
            if len(s) >= 3 and s.isalpha() and s.lower() not in _GENERIC_SEGMENTS}


def _code_tokens(f) -> set[str]:
    path = _path(f).lower()
    tokens = set(re.split(r"[/._-]+", path))
    return {t for t in tokens if len(t) >= 3}


def _version_key(v: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", v)[:4]) or (0,)


def upgrade_target(installed: str, fixed_lists: list[str]) -> str | None:
    """Lowest version that fixes every advisory, preferring each advisory's fix in the installed major."""
    current = _version_key(installed)
    chosen = []
    for fixed in fixed_lists:
        versions = [re.sub(r"^[^\dv]+", "", v.strip()) for v in fixed.split(",")]  # some advisories say ">=2.6.0"
        candidates = [v for v in versions if v and _version_key(v) > current]
        if not candidates:
            return None
        same_major = [v for v in candidates if _version_key(v)[0] == current[0]]
        chosen.append(min(same_major or candidates, key=_version_key))
    return max(chosen, key=_version_key) if chosen else None


# --------------------------------------------------------------------------- per-finding score
def score_finding(f) -> Scored:
    extra = f.extra or {}
    engine, sev = _engine(f), _sev(f)
    reasons: list[Reason] = []

    # The severity on the badge sets the base (sources disagree with CVSS now and then; one scale for all).
    cvss = f" (CVSS {float(f.cvss):.1f})" if f.cvss else ""
    reasons.append(Reason(f"{sev.capitalize()} severity{cvss}", SEVERITY_BASE.get(sev, 10)))

    # Exploitation in the wild and likelihood (CVE findings).
    if extra.get("kev") is True:
        reasons.append(Reason("Known to be exploited in the wild (CISA KEV)", 30))
        if str((extra.get("kev_details") or {}).get("ransomware", "")).lower() == "known":
            reasons.append(Reason("Used in ransomware campaigns", 5))
    epss = extra.get("epss")
    if isinstance(epss, int | float):
        pct = f"{epss * 100:.0f}%" if epss >= 0.01 else "under 1%"
        if epss >= 0.5:
            reasons.append(Reason(f"High chance of exploitation in the next 30 days (EPSS {pct})", 15))
        elif epss >= 0.1:
            reasons.append(Reason(f"Real chance of exploitation in the next 30 days (EPSS {pct})", 8))
        elif epss < 0.01 and extra.get("kev") is not True:
            reasons.append(Reason(f"Exploitation unlikely in the next 30 days (EPSS {pct})", -8))

    if extra.get("malicious"):
        reasons.append(Reason("Flagged as a malicious package (OSV) — remove it now", 40))
    if engine == "sca":
        reachable = extra.get("reachable")
        if reachable == "imported":
            reasons.append(Reason("This package is imported by your code", 8))
        elif reachable == "not_imported" and extra.get("dependency") != "indirect":
            # For an indirect package this says nothing new: another package loads it, and it can still run.
            reasons.append(Reason("Listed as a dependency but never imported by your code", -6))
        if extra.get("dependency") == "direct":
            reasons.append(Reason("Direct dependency of your project"))
        elif extra.get("dependency") == "indirect":
            reasons.append(Reason("Indirect dependency (comes in through another package)", -6))
        if extra.get("fixed_version"):
            reasons.append(Reason(f"Fixed in {extra['fixed_version']}"))
        else:
            reasons.append(Reason("No fixed version published yet", -3))

    # How sure we are.
    verdict = (extra.get("ai_triage") or {}).get("verdict")
    if verdict == "true_positive":
        reasons.append(Reason("AI review: likely a real issue", 8))
    elif verdict == "false_positive":
        reasons.append(Reason("AI review: likely a false alarm", -30))
    if engine == "sast":
        if extra.get("taint_tracked"):
            # Our own code reached by user input: the code-side equivalent of "reachable and exposed".
            reasons.append(Reason("User input reaches this code (data flow traced)", 10))
        confidence = str(extra.get("confidence") or "").upper()
        if confidence == "LOW":
            reasons.append(Reason("The rule that found it has low confidence", -8))
        elif confidence == "HIGH":
            reasons.append(Reason("The rule that found it has high confidence", 3))
    if engine == "dast":
        reasons.append(Reason("Seen on the running application", 8))
        if extra.get("exchange"):
            reasons.append(Reason("The scanner's request and the response are recorded, so it can be checked"))
        confidence = str(extra.get("confidence") or "").lower()
        if confidence in ("high", "confirmed"):
            reasons.append(Reason("The website scanner is confident", 5))
        elif confidence == "low":
            reasons.append(Reason("The website scanner has low confidence", -8))
    if engine == "logic":
        reasons.append(Reason("Suspected: flagged by AI logic review — confirm before fixing", -5))
        confidence = str(extra.get("confidence") or "").lower()
        if confidence == "high":
            reasons.append(Reason("The review is confident", 4))
        elif confidence == "low":
            reasons.append(Reason("The review is unsure", -6))
    if engine == "threat_model":
        likelihood = str(extra.get("likelihood") or "").lower()
        if likelihood == "high":
            reasons.append(Reason("Threat model rates it likely", 4))
        elif likelihood == "low":
            reasons.append(Reason("Threat model rates it unlikely", -4))

    # Where it is.
    path = _path(f)
    if path and _TEST_PATH.search(path):
        reasons.append(Reason("In test or example code", -15))
    elif path and _THIRD_PARTY_PATH.search(path):
        reasons.append(Reason("In third-party or minified code", -15))
    if f.rule_id.startswith("secret.") or "hardcoded-secret" in families(f):
        reasons.append(Reason("Hard-coded secret: rotate it, then remove it from the code"))

    return Scored(finding=f, score=_clamp(sum(r.points for r in reasons)), reasons=reasons, families=families(f))


def _clamp(n: int) -> int:
    return max(0, min(100, n))


# --------------------------------------------------------------------------- grouping
def prioritize(findings: list) -> list[Issue]:
    """Rank a project's open findings into issues, most urgent first."""
    scored = [score_finding(f) for f in findings]
    by_engine: dict[str, list[Scored]] = defaultdict(list)
    for s in scored:
        by_engine[_engine(s.finding)].append(s)

    issues: list[Issue] = []
    issues += _package_issues(by_engine["sca"])
    issues += _grouped(by_engine["sast"] + by_engine["demo"],
                       key=lambda s: (_engine(s.finding), s.finding.rule_id, _path(s.finding) or where_of(s.finding)))
    issues += _grouped(by_engine["logic"], key=lambda s: (s.finding.rule_id, _path(s.finding)))
    issues += _grouped(by_engine["dast"], key=lambda s: s.finding.rule_id)
    issues += [Issue(primary=s, members=[s]) for s in by_engine["threat_model"]]

    _merge_cve_confirmations(issues)
    _merge_code_and_website(issues)
    _back_threats(issues)
    for issue in issues:
        _finish(issue)
    issues.sort(key=lambda i: (-i.score, -SEVERITY_RANK.get(_sev(i.primary.finding), 0), -len(i.members), i.title))
    return issues


def _grouped(items: list[Scored], key) -> list[Issue]:
    groups: dict[Any, list[Scored]] = defaultdict(list)
    for s in items:
        groups[key(s)].append(s)
    return [Issue(primary=max(g, key=lambda s: s.score), members=g) for g in groups.values()]


def _versions(f: Any) -> list[str]:
    """Installed versions a dependency finding applies to (one lockfile can hold several copies)."""
    return [v.strip() for v in str((f.location or {}).get("version") or "").split(",") if v.strip()]


def _upgrade_advice(name: str, members: list[Scored]) -> tuple[str | None, bool, bool]:
    """(what to upgrade, does it fix everything, is a major version needed).

    Worked out per installed copy: with 0.0.10 and 1.2.0 both installed, "upgrade to 0.2.4" would downgrade one."""
    fixes: dict[str, list[str | None]] = defaultdict(list)
    for m in members:
        for v in _versions(m.finding):
            fixes[v].append((m.finding.extra or {}).get("fixed_version"))
    targets = {v: upgrade_target(v, lists) if all(lists) else None for v, lists in fixes.items()}
    by_target: dict[str, list[str]] = defaultdict(list)
    for v in sorted(targets, key=_version_key):
        if targets[v]:
            by_target[targets[v]].append(v)
    if not by_target:
        known = any((m.finding.extra or {}).get("fixed_version") for m in members)
        return (f"Upgrade {name} (fixed versions differ per advisory; see details)" if known else None), False, False
    major = any(t and _version_key(t)[0] != _version_key(v)[0] for v, t in targets.items())
    steps = [f"{', '.join(vs)} to {t}" for t, vs in by_target.items()]
    text = f"Upgrade {name} from {steps[0]}" if len(steps) == 1 else f"Upgrade {name}: {'; '.join(steps)}"
    left = [v for v, t in targets.items() if not t]
    if left:
        text += f". No full fix yet for {', '.join(sorted(left, key=_version_key))}"
    return text, not left, major


def _package_issues(items: list[Scored]) -> list[Issue]:
    groups: dict[tuple, list[Scored]] = defaultdict(list)
    for s in items:
        loc = s.finding.location or {}
        groups[(loc.get("ecosystem"), loc.get("name"))].append(s)
    issues = []
    for (_eco, name), members in groups.items():
        primary = max(members, key=lambda s: s.score)
        issue = Issue(primary=primary, members=members)
        issue.action, complete, major = _upgrade_advice(str(name), members)
        if major:
            issue.reasons.append(Reason("Needs a major-version upgrade: check for breaking changes"))
        if len(members) > 1:
            n = len(members)
            versions = sorted({v for m in members for v in _versions(m.finding)}, key=_version_key)
            issue.title = f"{n} vulnerabilities in {name} {', '.join(versions)}".strip()
            primary.reasons = [r for r in primary.reasons if not r.text.startswith("Fixed in ")]
            text = f"One upgrade fixes all {n}" if complete else f"{n} vulnerabilities in this package"
            issue.reasons.append(Reason(text, min(6, 2 * (n - 1))))
        bad = [m for m in members if (m.finding.extra or {}).get("malicious")]
        if bad:  # malware: "upgrade" or "2 vulnerabilities" would hide what this is
            versions = ", ".join(sorted({v for m in bad for v in _versions(m.finding)}, key=_version_key))
            others = len(members) - len(bad)
            issue.title = f"Malicious package: {name} {versions}" + (
                f" (and {others} known vulnerabilit{'y' if others == 1 else 'ies'})" if others else "")
            issue.action = f"Remove {name} {versions} now, and check every machine that installed it"
        issues.append(issue)
    return issues


def _merge_cve_confirmations(issues: list[Issue]) -> None:
    """nuclei reporting a CVE that a dependency finding also has: same issue, confirmed on the running app."""
    cve_issue = {}
    for issue in issues:
        for m in issue.members:
            if _engine(m.finding) == "sca":
                cve_issue[m.finding.rule_id] = issue
    for issue in list(issues):
        f = issue.primary.finding
        if _engine(f) != "dast" or not f.rule_id.startswith("CVE-") or f.rule_id not in cve_issue:
            continue
        target = cve_issue[f.rule_id]
        target.members += issue.members
        target.reasons.append(Reason(f"Confirmed on the running app: {f.rule_id} detected at {where_of(f)}", 20))
        issues.remove(issue)


def _merge_code_and_website(issues: list[Issue]) -> None:
    """A code finding and a website finding of the same kind: merge when the route matches the file,
    otherwise note that the website scan saw the same kind of issue."""
    website = [i for i in issues if _engine(i.primary.finding) == "dast"]
    code = [i for i in issues if _engine(i.primary.finding) == "sast"]
    merged: set[int] = set()
    for c in code:
        fams = c.primary.families & _CONFIRMABLE
        if not fams:
            continue
        tokens = set().union(*(_code_tokens(m.finding) for m in c.members))
        best = None
        for w in website:
            shared = fams & w.primary.families
            if not shared:
                continue
            routes = [m.finding for m in w.members]
            match = next((r for r in routes if _route_tokens(_url_path(r)) & tokens), None)
            if match is not None:
                best = (w, match, shared)
                break
            if best is None:
                best = (w, None, shared)
        if best is None:
            continue
        w, match, shared = best
        label = FAMILY_LABEL[sorted(shared)[0]]
        if match is not None:
            if id(w) not in merged:  # a website finding joins the first matching code issue
                c.members += w.members
                merged.add(id(w))
            c.reasons.append(Reason(f"Confirmed on the running app: the website scan found {label} at "
                                    f"{where_of(match)}", 20))
        else:
            # Only a note: proof elsewhere in the app doesn't make this file more exploitable.
            sample = w.primary.finding
            c.reasons.append(Reason(f"The website scan found {label} too (at {where_of(sample)}); "
                                    "not matched to this file"))
    issues[:] = [i for i in issues if id(i) not in merged]


# Families too broad to say a scanner finding is evidence for a specific design threat.
_TOO_BROAD_TO_BACK = {"information-disclosure", "cleartext-transport"}


def _back_threats(issues: list[Issue]) -> None:
    """Code or website evidence of the same kind backs a threat; a library CVE doesn't (different flaw)."""
    by_family: dict[str, Issue] = {}
    for issue in sorted(issues, key=lambda i: -i.primary.score):
        if _engine(issue.primary.finding) not in ("sast", "dast"):
            continue
        for fam in issue.primary.families - _TOO_BROAD_TO_BACK:
            by_family.setdefault(fam, issue)
    for issue in issues:
        if _engine(issue.primary.finding) != "threat_model":
            continue
        backing = next((by_family[f] for f in sorted(issue.primary.families) if f in by_family), None)
        if backing is not None:
            issue.reasons.append(Reason(f"Backed by a scanner finding: {backing.title or backing.primary.finding.title}"
                                        f" ({where_of(backing.primary.finding)})", 10))
        else:
            issue.reasons.append(Reason("Design-level threat: no scanner has found it yet; review the design", -10))


def _finish(issue: Issue) -> None:
    engine = _engine(issue.primary.finding)
    same_engine = {_engine(m.finding) for m in issue.members} == {engine}
    if len(issue.members) > 1 and same_engine and engine != "sca":  # packages say "N vulnerabilities" instead
        if not issue.title:
            issue.title = f"{issue.primary.finding.title} ({len(issue.members)} places)"
        issue.reasons.append(Reason(f"Found in {len(issue.members)} places", min(6, 2 * (len(issue.members) - 1))))
    extra_points = sum(r.points for r in issue.reasons)
    issue.score = _clamp(issue.primary.score + extra_points)
    # The primary finding's reasons first, then what the issue adds; drop exact repeats.
    seen, reasons = set(), []
    for r in issue.primary.reasons + issue.reasons:
        if r.text not in seen:
            seen.add(r.text)
            reasons.append(r)
    issue.reasons = reasons
