"""Security report for a project: one HTML document, served as-is or rendered to PDF.

Laid out like a penetration-test report (scope, limits, method, issues with evidence and how to check them, retests,
accepted risks), but it never claims to be one: it says that no person verified the findings.

Every value is HTML-escaped (finding text comes from scanned code), and the PDF renderer
may not fetch any URL, so report content can't make the server reach other hosts.
"""
from collections import Counter
from datetime import UTC, datetime, timedelta
from html import escape

from jovian.findings.display import where
from jovian.findings.priority import Issue, prioritize
from jovian.models import Finding, Project, Scan, ThreatModel
from jovian.models.enums import Engine, FindingStatus, ScanStatus, Severity
from jovian.reports.standards import WSTG_VERSION, how_to_check, references
from jovian.scans.retest import CHANGED, INCONCLUSIVE, NOT_FOUND, RETEST_KEY, STILL_PRESENT
from jovian.threat_model.guidance import ASVS_VERSION
from jovian.threat_model.verify import STATE_TEXT

ENGINE_LABEL = {Engine.SAST: "Code (SAST)", Engine.SCA: "Dependencies (SCA)", Engine.DAST: "Web app (DAST)",
                Engine.THREAT_MODEL: "Threat model", Engine.LOGIC: "Logic review (suspected)",
                Engine.DEMO: "Demo"}
ENGINES = [Engine.SAST, Engine.LOGIC, Engine.SCA, Engine.DAST, Engine.THREAT_MODEL]
SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
SEV_COLOR = {Severity.CRITICAL: "#dc2626", Severity.HIGH: "#c2410c", Severity.MEDIUM: "#b45309",
             Severity.LOW: "#0369a1", Severity.INFO: "#64748b"}
RETEST_LABEL = {STILL_PRESENT: "Still there", CHANGED: "Changed, still there", NOT_FOUND: "No longer found",
                INCONCLUSIVE: "Can't tell"}
MAX_ROWS = 1000
MAX_ISSUES = 200
MAX_DETAILED = 40
MAX_CLOSED = 100
MAX_LOCATIONS = 10
STALE_DAYS = 30

CSS = """
@page { size: A4; margin: 18mm 16mm 20mm;
  @bottom-left { content: "Confidential"; font-size: 8pt; color: #64748b; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 8pt; color: #64748b; } }
body { font-family: "DejaVu Sans", Arial, sans-serif; font-size: 9.5pt; color: #0f172a; line-height: 1.4; }
h1 { font-size: 22pt; margin: 0 0 4pt; } h2 { font-size: 14pt; margin: 18pt 0 6pt; border-bottom: 1px solid #e2e8f0; padding-bottom: 3pt; }
h2.plain { border: 0; } h3 { font-size: 10.5pt; margin: 10pt 0 2pt; }
h4 { font-size: 8pt; margin: 6pt 0 1pt; color: #475569; text-transform: uppercase; }
h2, h3, h4 { page-break-after: avoid; } p { margin: 3pt 0; } ol, ul { margin: 3pt 0; padding-left: 16pt; } li { margin: 2pt 0; }
a { color: #4338ca; text-decoration: none; }
.nowrap { white-space: nowrap; } .muted { color: #64748b; } .small { font-size: 8pt; } .pre { white-space: pre-line; }
.note { border: 1px solid #f59e0b; background: #fffbeb; border-radius: 4pt; padding: 6pt 8pt; }
.cards { display: flex; gap: 8pt; margin: 8pt 0; } .card { flex: 1; border: 1px solid #e2e8f0; border-radius: 6pt; padding: 8pt; }
.card .n { font-size: 18pt; font-weight: bold; }
.sev { display: inline-block; padding: 1pt 5pt; border-radius: 3pt; color: white; font-size: 7.5pt; font-weight: bold; text-transform: uppercase; }
.tag { background: #fef3c7; color: #92400e; border-radius: 3pt; padding: 0 3pt; font-size: 7.5pt; }
table { width: 100%; border-collapse: collapse; margin-top: 4pt; } th, td { text-align: left; vertical-align: top; padding: 3pt 4pt; border-bottom: 1px solid #e2e8f0; }
tr { page-break-inside: avoid; } thead { display: table-header-group; page-break-after: avoid; } .keep { page-break-inside: avoid; } th { font-size: 8pt; color: #475569; text-transform: uppercase; } .facts th { width: 80pt; }
.where, .code { font-family: "DejaVu Sans Mono", monospace; font-size: 7.5pt; word-break: break-all; }
.detail { border-top: 2pt solid #0f172a; margin-top: 14pt; padding-top: 4pt; } .detail h3 { font-size: 12pt; margin-top: 2pt; }
.toc { list-style: none; padding: 0; } .toc a::after { content: leader(".") target-counter(attr(href), page); color: #64748b; }
pre { white-space: pre-wrap; word-break: break-all; font-family: "DejaVu Sans Mono", monospace; font-size: 7.5pt; background: #f1f5f9; padding: 4pt; margin: 2pt 0; }
"""

METHOD = (
    "<h2 id='method'>Method</h2><table><thead><tr><th>Scan</th><th>How it works</th></tr></thead>"
    "<tr><td>Code (SAST)</td><td>OpenGrep rules and gitleaks read the source for insecure code and hard-coded secrets. "
    "An AI may review the results.</td></tr>"
    "<tr><td>Logic review</td><td>An AI reads routes and handlers for access-control and business-logic flaws. Its "
    "findings are suspicions.</td></tr>"
    "<tr><td>Dependencies (SCA)</td><td>Trivy compares library versions with known vulnerabilities. FIRST EPSS and CISA "
    "KEV add how likely exploitation is, and osv.dev lists malicious packages.</td></tr>"
    "<tr><td>Web app (DAST)</td><td>ZAP and nuclei visit the running site. A passive scan only looks; an active scan sends "
    "test requests. Only verified domains can be scanned.</td></tr>"
    "<tr><td>Threat model</td><td>An AI builds a model of the system from its code and lists design risks (STRIDE).</td></tr>"
    "</table><h3>Severity</h3><table>"
    "<tr><td>Critical</td><td>Likely to give an attacker control of the system or its data. Fix now.</td></tr>"
    "<tr><td>High</td><td>Serious damage is possible. Fix in the next release.</td></tr>"
    "<tr><td>Medium</td><td>Harmful together with something else, or limited in reach. Plan a fix.</td></tr>"
    "<tr><td>Low, info</td><td>Weakens defences or gives an attacker hints. Fix when convenient.</td></tr></table>"
    "<p class='small muted'>References: CWE; OWASP Top 10; OWASP Web Security Testing Guide "
    f"{WSTG_VERSION} (WSTG); OWASP Application Security Verification Standard {ASVS_VERSION} (ASVS). A reference names the "
    "test or requirement that covers an issue. It does not mean the whole standard was tested.</p>"
)


# --------------------------------------------------------------------------- small helpers
def _t(value: object, limit: int = 4000) -> str:
    """Escape for HTML and cut very long text (it all comes from scanned code, sites or the AI)."""
    text = "" if value is None else str(value)
    return escape(text if len(text) <= limit else text[:limit] + " … [cut]")


def _sev(s: Severity) -> str:
    return f'<span class="sev" style="background:{SEV_COLOR[s]}">{escape(s.value)}</span>'


def _where(f: Finding) -> str:
    return _t(where(f), 300)


def _when(d: datetime | None) -> str:
    return f"{d:%Y-%m-%d %H:%M} UTC" if d else "unknown"


def _suspected(issue: Issue) -> bool:
    return bool((issue.primary.finding.extra or {}).get("suspected"))


def _title(issue: Issue) -> str:
    return issue.title or issue.primary.finding.title


def _source(s: Scan | None) -> dict:
    return ((s.artifacts or {}).get("source") or {}) if s else {}


def _what_was_tested(s: Scan) -> str:
    """The exact target of a scan: repository and commit, uploaded file, or address and mode."""
    config, code = s.config or {}, _source(s)
    if s.engine == Engine.DAST:
        login = "logged in" if (s.artifacts or {}).get("authenticated") else "not logged in"
        return f"{config.get('target')} · {config.get('mode')} · {login} · time limit {config.get('max_minutes')} min"
    if code.get("type") == "upload":
        return f"Uploaded {code.get('filename')} · SHA-256 {str(code.get('sha256'))[:16]}…"
    if code.get("type") == "repo":
        commit = f"commit {code['commit'][:12]}" if code.get("commit") else "commit not recorded"
        return " · ".join(str(x) for x in (code.get("url"), code.get("branch") or "default branch", commit) if x)
    return "Version not recorded (this scan is older than the current report)"


def _retest_line(s: Scan) -> str:
    answer = (s.summary or {}).get("retest") or {}
    if s.status == ScanStatus.SUCCEEDED and answer:
        return f"<b>{RETEST_LABEL[answer['result']]}</b> ({_when(s.finished_at)}). {_t(answer.get('detail'), 400)}"
    return f"Last retest: {_t(s.status.value)} ({_when(s.created_at)})."


def _latest_retest(issue: Issue, retests: dict[str, list[Scan]]) -> Scan | None:
    runs = [s for m in issue.members for s in retests.get(str(m.finding.id), [])]
    return max(runs, key=lambda s: s.created_at) if runs else None


def coverage_gaps(latest: dict[Engine, Scan], now: datetime) -> list[str]:
    """What the results can't tell the reader. The most important part of an honest report."""
    missing = {
        Engine.SAST: "the source code was not checked", Engine.LOGIC: "access control and business logic were not reviewed",
        Engine.SCA: "dependencies were not checked", Engine.DAST: "the running website was not tested",
        Engine.THREAT_MODEL: "design risks were not assessed",
    }
    gaps = [f"{ENGINE_LABEL[e]}: not run, so {what}." for e, what in missing.items() if e not in latest]
    dast = latest.get(Engine.DAST)
    if dast is not None:
        if (dast.config or {}).get("mode") != "active":
            gaps.append("The website scan was passive: it looked at pages but did not test for injection and similar flaws.")
        if not (dast.artifacts or {}).get("authenticated"):
            gaps.append("The website was scanned without a login, so pages behind it were not tested.")
    for e, s in latest.items():
        gaps += [f"{ENGINE_LABEL[e]}: {w}" for w in (s.summary or {}).get("warnings") or []]
        if s.finished_at and now - s.finished_at > timedelta(days=STALE_DAYS):
            gaps.append(f"{ENGINE_LABEL[e]}: last run {(now - s.finished_at).days} days ago; the application may have "
                        "changed since.")
    if len({_source(s)["commit"] for s in latest.values() if _source(s).get("commit")}) > 1:
        gaps.append("The code scans ran on different commits, so their results describe different versions.")
    gaps.append("No person has tested the application or checked these findings by hand as part of this report.")
    return gaps


# --------------------------------------------------------------------------- sections
def _cover(project: Project, kind: str, times: list[datetime], generated_by: str, scope: str, now: datetime) -> str:
    period = f"{_when(min(times))} to {_when(max(times))}" if times else "no completed scans"
    about = f"<p class='muted'>{_t(project.description, 600)}</p>" if project.description else ""
    return (
        f"<div class='muted'>{kind}</div><h1>{_t(project.name)}</h1>{about}<table class='facts'>"
        f"<tr><th>Report date</th><td>{_when(now)}</td></tr><tr><th>Scans run</th><td>{period}</td></tr>"
        f"<tr><th>Prepared by</th><td>Jovian, requested by {_t(generated_by)}</td></tr>"
        f"<tr><th>Contents</th><td>{_t(scope)}</td></tr>"
        "<tr><th>Reviewed by</th><td>________________________ (not yet reviewed by a person)</td></tr></table>"
        "<p class='note'><b>Automated assessment.</b> These findings come from security scanners and AI-assisted review. "
        "No human tester has verified them, so this is not a manual penetration test.</p>"
    )


def _summary(issues: list[Issue], latest: dict[Engine, Scan], fixed: int) -> str:
    by_sev = Counter(i.primary.finding.severity for i in issues)
    serious = by_sev[Severity.CRITICAL] + by_sev[Severity.HIGH]
    suspected = sum(map(_suspected, issues))
    kev = sum(1 for i in issues if any((m.finding.extra or {}).get("kev") is True for m in i.members))
    out = ["<h2 id='summary'>Summary</h2>"]
    if not latest:
        out.append("<p>No scan has completed yet, so there is nothing to report on.</p>")
    elif not issues:
        out.append("<p>There are no open issues in the contents covered here. That is not proof that there are none: see "
                   "the limits below.</p>")
    else:
        text = f"<b>{len(issues)} open issue{'' if len(issues) == 1 else 's'}</b>, {serious} of them critical or high."
        if kev:
            text += f" <b>Attackers are known to exploit {kev} of them</b> (CISA KEV)."
        if suspected:
            text += f" {suspected} came from the AI logic review and still need a person to confirm them."
        out.append(f"<p>{text}</p>")
    cards = [("Open issues", len(issues), "#0f172a"), ("Critical and high", serious, "#dc2626"),
             ("Known exploited", kev, "#dc2626"), ("Closed so far", fixed, "#059669")]
    out.append("<div class='cards'>" + "".join(
        f"<div class='card'><div class='muted small'>{label}</div><div class='n' style='color:{color}'>{n}</div></div>"
        for label, n, color in cards) + "</div>")
    if issues:
        out.append("<h3>Fix first</h3><ol>" + "".join(
            f"<li>{_sev(i.primary.finding.severity)} <b>{_t(_title(i), 200)}</b>"
            f"{f'<br>{_t(i.action, 300)}' if i.action else ''}</li>" for i in issues[:5]) + "</ol>")
    return "".join(out)


def _scope_section(latest: dict[Engine, Scan], now: datetime) -> str:
    rows = "".join(
        f"<tr><td>{ENGINE_LABEL[e]}</td><td>{_t(_what_was_tested(latest[e]), 400) if e in latest else 'Not run'}</td>"
        f"<td>{_when(latest[e].finished_at) if e in latest else '—'}</td></tr>" for e in ENGINES)
    gaps = "".join(f"<li>{_t(g, 500)}</li>" for g in coverage_gaps(latest, now))
    return ("<h2 id='scope'>Scope and limits</h2><table class='keep'><thead><tr><th>Scan</th><th>What was tested</th><th>Latest run</th></tr></thead>"
            f"{rows}</table><h3>What these results can't tell you</h3><ul>{gaps}</ul>")


def _issue_table(issues: list[Issue], detailed: set[int], retests: dict[str, list[Scan]]) -> str:
    out = ["<h2 id='issues'>Issues by priority</h2>"]
    if not issues:
        return out[0] + "<p>No open issues.</p>"
    out.append("<p class='small muted'>Findings that share one fix are merged. Priority (0 to 100) weighs severity, known "
               "exploitation, likelihood, certainty and whether a second scanner agrees.</p>"
               "<table><thead><tr><th>No.</th><th>Severity</th><th>Issue</th><th>Priority</th><th>Retest</th></tr></thead>")
    for n, i in enumerate(issues[:MAX_ISSUES], 1):
        last = _latest_retest(i, retests)
        answer = ((last.summary or {}).get("retest") or {}).get("result") if last else None
        number = f"<a href='#issue-{n}'>J-{n:02d}</a>" if n in detailed else f"J-{n:02d}"
        tag = " <span class='tag'>suspected</span>" if _suspected(i) else ""
        action = f"<div class='small'>{_t(i.action, 200)}</div>" if i.action else ""
        out.append(f"<tr><td>{number}</td><td>{_sev(i.primary.finding.severity)}</td><td>{_t(_title(i), 200)}{tag}{action}"
                   f"</td><td>{i.score}</td><td>{RETEST_LABEL.get(answer, '—')}</td></tr>")
    out.append("</table>")
    if len(issues) > MAX_ISSUES:
        out.append(f"<p class='small muted'>{len(issues) - MAX_ISSUES} lower-priority issues are not listed; export the CSV "
                   "for all of them.</p>")
    return "".join(out)


def _issue_detail(n: int, issue: Issue, latest: dict[Engine, Scan], retests: dict[str, list[Scan]]) -> str:
    d, f = issue.as_dict(), issue.primary.finding
    if _suspected(issue):
        certainty = "Suspected by the AI logic review; a person has to confirm it"
    elif any(r["text"].startswith("Confirmed on the running app") for r in d["reasons"]):
        certainty = "Two scanners agree: found in the code or dependencies, and on the running app"
    else:
        certainty = "Reported by a scanner; not checked by a person"
    found_by = ", ".join(ENGINE_LABEL[Engine(e)] for e in d["engines"])
    out = [
        f"<div class='detail' id='issue-{n}'><h3>J-{n:02d} · {_t(d['title'], 300)}</h3><table class='facts'>"
        f"<tr><th>Severity</th><td class='nowrap'>{_sev(f.severity)}{f' CVSS {f.cvss}' if f.cvss else ''}</td>"
        f"<th>Priority</th><td>{d['score']} of 100</td></tr>"
        f"<tr><th>Found by</th><td>{_t(found_by)}</td><th>Certainty</th><td>{certainty}</td></tr>"
        f"<tr><th>References</th><td colspan='3'>{_t(', '.join(references(f)))}</td></tr></table>"
    ]

    def part(heading: str, body: str) -> None:
        out.append(f"<h4>{heading}</h4>{body}")

    places = d["locations"]
    more = f"<br>and {len(places) - MAX_LOCATIONS} more" if len(places) > MAX_LOCATIONS else ""
    part("Where", f"<p class='code'>{'<br>'.join(_t(w, 300) for w in places[:MAX_LOCATIONS])}{more}</p>")
    if f.engine == Engine.SCA and len(issue.members) > 1:
        ids = [m.finding.rule_id for m in issue.members if m.finding.engine == Engine.SCA]
        part("Advisories", f"<p>{_t(', '.join(ids[:20]))}{f' and {len(ids) - 20} more' if len(ids) > 20 else ''}</p>")
    if f.description:
        part("Problem", f"<p class='pre'>{_t(f.description, 1500)}</p>")
    if f.evidence:
        part("Evidence", f"<pre>{_t(f.evidence, 1200)}</pre>")
    exchange = next((e for m in issue.members if (e := (m.finding.extra or {}).get("exchange"))), None)
    steps = how_to_check(f, _source(latest.get(f.engine)))
    if steps:
        part("How to check it", "<ol>" + "".join(f"<li>{_t(s, 600)}</li>" for s in steps) + "</ol>")
    for side in ("request", "response") if exchange else ():
        body = exchange[side].get("body")
        text = str(exchange[side].get("headers") or "") + (f"\n\n{body}" if body else "")
        part(f"Recorded {side} (secrets masked)", f"<pre>{_t(text, 1500)}</pre>")
    fix = d["action"] or f.remediation
    if fix:
        part("Fix", f"<p class='pre'>{_t(fix, 1500)}</p>")
    last = _latest_retest(issue, retests)
    part("Retest", f"<p>{_retest_line(last) if last else 'Not retested yet.'}</p>")
    return "".join(out) + "</div>"


def _threats(threat_model: ThreatModel, checks: list[dict]) -> str:
    out = [f"<h2 id='threats'>Design risks (threat model, version {threat_model.version})</h2>"
           f"<p>{_t((threat_model.model or {}).get('summary'), 1500)}</p>"]
    if checks:
        out.append("<p class='small muted'>Each open risk compared with what the scans found. The match is by kind of issue in "
                   "this project, not by component.</p>"
                   "<table><thead><tr><th>Severity</th><th>Risk</th><th>State</th><th>Requirements</th></tr></thead>")
        out += [f"<tr><td>{_sev(Severity(c['severity']))}</td><td>{_t(c['title'], 200)}</td><td>{STATE_TEXT[c['state']]}</td>"
                f"<td class='small'>{_t(', '.join('ASVS ' + r['id'] for r in c['requirements']))}</td></tr>" for c in checks]
        out.append("</table>")
    return "".join(out)


def _closed(fixed: list[Finding], decided: list[Finding], retests: dict[str, list[Scan]]) -> str:
    out = ["<h2 id='closed'>Closed and accepted</h2>"]
    if fixed:
        out.append("<h3>No longer reported</h3><p class='small muted'>Closed because a later scan that looked in the same place didn't "
                   "report them. That usually means a fix; the last column says when it doesn't, or when a retest was done.</p><table><thead><tr><th>Issue</th><th>Where</th><th>Closed</th><th>Basis</th></tr></thead>")
        for f in fixed[:MAX_CLOSED]:
            runs = retests.get(str(f.id))
            basis = _retest_line(runs[0]) if runs else _t(f.status_reason or "No longer reported by a later scan", 300)
            out.append(f"<tr><td>{_t(f.title, 160)}</td><td class='where'>{_where(f)}</td><td>{_when(f.fixed_at)}</td>"
                       f"<td class='small'>{basis}</td></tr>")
        out.append("</table>")
        if len(fixed) > MAX_CLOSED:
            out.append(f"<p class='small muted'>and {len(fixed) - MAX_CLOSED} more.</p>")
    if decided:
        out.append("<h3>Accepted risks and false positives</h3><p class='small muted'>Decided by the team. They are not counted "
                   "as open issues.</p>"
                   "<table><thead><tr><th>Severity</th><th>Issue</th><th>Decision</th><th>Reason given</th></tr></thead>")
        for f in decided[:MAX_CLOSED]:
            out.append(f"<tr><td>{_sev(f.severity)}</td><td>{_t(f.title, 160)}<div class='where'>{_where(f)}</div></td>"
                       f"<td>{_t(f.status.value.replace('_', ' '))}</td><td>{_t(f.status_reason or 'none', 500)}</td></tr>")
        out.append("</table>")
        if len(decided) > MAX_CLOSED:
            out.append(f"<p class='small muted'>and {len(decided) - MAX_CLOSED} more.</p>")
    return "".join(out)


def _appendix(findings: list[Finding]) -> str:
    out = [f"<h2 id='appendix'>Appendix: all open findings ({len(findings)})</h2>"]
    if len(findings) > MAX_ROWS:
        out.append(f"<p class='muted small'>Showing the first {MAX_ROWS}; export the CSV for the full list.</p>")
    out.append("<table><thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Scan</th></tr></thead>")
    out += [f"<tr><td>{_sev(f.severity)}</td><td>{_t(f.title, 200)}<div class='small muted'>{_t(f.rule_id)}</div></td>"
            f"<td class='where'>{_where(f)}</td><td class='small'>{ENGINE_LABEL[f.engine]}</td></tr>"
            for f in findings[:MAX_ROWS]]
    return "".join(out) + "</table>"


def build_report_html(*, project: Project, findings: list[Finding], closed: list[Finding], scans: list[Scan],
                      threat_model: ThreatModel | None, threat_checks: list[dict], generated_by: str, scope: str,
                      summary_only: bool = False) -> str:
    """The report. ``findings``: open ones in scope; ``closed``: fixed, accepted and false positives in scope;
    ``scans``: newest first."""
    now = datetime.now(UTC)
    latest: dict[Engine, Scan] = {}
    retests: dict[str, list[Scan]] = {}
    for s in scans:
        if s.status == ScanStatus.SUCCEEDED:
            latest.setdefault(s.engine, s)
        if (s.config or {}).get(RETEST_KEY):
            retests.setdefault(s.config[RETEST_KEY], []).append(s)
    # Design threats have their own section; here are the issues scans reported.
    issues = [i for i in prioritize(findings) if i.primary.finding.engine != Engine.THREAT_MODEL]
    important = [(n, i) for n, i in enumerate(issues, 1) if i.primary.finding.severity in SEV_ORDER[:3]]
    detailed = [] if summary_only else important[:MAX_DETAILED]
    fixed = [f for f in closed if f.status == FindingStatus.FIXED]
    decided = [f for f in closed if f.status != FindingStatus.FIXED]
    times = [t for s in latest.values() for t in (s.started_at, s.finished_at) if t]
    kind = "Security summary for management" if summary_only else "Security assessment report"

    sections = [("summary", "Summary", _summary(issues, latest, len(fixed))),
                ("scope", "Scope and limits", _scope_section(latest, now))]
    if not summary_only:
        sections.append(("method", "Method", METHOD))
    sections.append(("issues", "Issues by priority", _issue_table(issues, {n for n, _ in detailed}, retests)))
    if detailed:
        rest = len(important) - len(detailed)
        note = (f"<p class='small muted'>{rest} more critical, high or medium issues are only in the table above.</p>"
                if rest else "")
        sections.append(("details", "Issue details", "<h2 id='details'>Issue details</h2>" + "".join(
            _issue_detail(n, i, latest, retests) for n, i in detailed) + note))
    if not summary_only:
        if threat_model is not None:
            sections.append(("threats", "Design risks", _threats(threat_model, threat_checks)))
        if closed:
            sections.append(("closed", "Closed and accepted", _closed(fixed, decided, retests)))
        sections.append(("appendix", "Appendix: all open findings", _appendix(findings)))

    contents = "" if summary_only else (
        "<h2 class='plain'>Contents</h2><ul class='toc'>"
        + "".join(f"<li><a href='#{anchor}'>{title}</a></li>" for anchor, title, _ in sections) + "</ul>")
    return (
        f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{_t(project.name)} — {kind}</title>"
        f"<style>{CSS}</style></head><body>{_cover(project, kind, times, generated_by, scope, now)}{contents}"
        + "".join(html for _, _, html in sections) + "</body></html>"
    )


# --------------------------------------------------------------------------- PDF
def _no_fetch_fetcher():
    """A WeasyPrint fetcher that refuses every URL (http, https, file, data...): the report is
    self-contained, so nothing in it may make the server fetch anything."""
    from weasyprint.urls import URLFetcher

    class NoFetch(URLFetcher):
        def fetch(self, url, *args, **kwargs):
            raise ValueError(f"Report rendering does not fetch resources ({str(url)[:80]})")

    return NoFetch(fail_on_errors=False)


def render_pdf(html: str) -> bytes:
    from weasyprint import HTML

    return HTML(string=html, url_fetcher=_no_fetch_fetcher()).write_pdf()
