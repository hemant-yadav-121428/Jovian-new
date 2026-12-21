"""Security report for a project: one HTML document, served as-is or rendered to PDF.

Every value is HTML-escaped (finding text comes from scanned code), and the PDF renderer
may not fetch any URL, so report content can't make the server reach other hosts.
"""
from collections import Counter
from datetime import UTC, datetime
from html import escape

from jovian.findings.display import where
from jovian.findings.priority import prioritize
from jovian.models import Finding, Project, Scan, ThreatModel
from jovian.models.enums import ACTIVE_FINDING_STATUSES, Engine, Severity

ENGINE_LABEL = {Engine.SAST: "Code (SAST)", Engine.SCA: "Dependencies (SCA)", Engine.DAST: "Web app (DAST)",
                Engine.THREAT_MODEL: "Threat model", Engine.LOGIC: "Logic review (suspected)",
                Engine.DEMO: "Demo"}
SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
SEV_COLOR = {Severity.CRITICAL: "#dc2626", Severity.HIGH: "#f97316", Severity.MEDIUM: "#f59e0b",
             Severity.LOW: "#0ea5e9", Severity.INFO: "#64748b"}
MAX_ROWS = 1000
TOP_N = 15

CSS = """
@page { size: A4; margin: 18mm 16mm 20mm;
  @bottom-left { content: "Jovian security report — confidential"; font-size: 8pt; color: #64748b; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 8pt; color: #64748b; } }
body { font-family: "DejaVu Sans", Arial, sans-serif; font-size: 9.5pt; color: #0f172a; line-height: 1.4; }
h1 { font-size: 22pt; margin: 0 0 4pt; } h2 { font-size: 14pt; margin: 18pt 0 6pt; border-bottom: 1px solid #e2e8f0; padding-bottom: 3pt; }
h3 { font-size: 10.5pt; margin: 10pt 0 2pt; }
.muted { color: #64748b; } .small { font-size: 8pt; }
.cards { display: flex; gap: 8pt; margin: 8pt 0; } .card { flex: 1; border: 1px solid #e2e8f0; border-radius: 6pt; padding: 8pt; }
.card .n { font-size: 18pt; font-weight: bold; }
.sev { display: inline-block; padding: 1pt 5pt; border-radius: 3pt; color: white; font-size: 7.5pt; font-weight: bold; text-transform: uppercase; }
table { width: 100%; border-collapse: collapse; margin-top: 4pt; } th, td { text-align: left; vertical-align: top; padding: 3pt 4pt; border-bottom: 1px solid #e2e8f0; }
th { font-size: 8pt; color: #475569; text-transform: uppercase; } td.where { font-family: "DejaVu Sans Mono", monospace; font-size: 7.5pt; word-break: break-all; }
.issue { page-break-inside: avoid; border-left: 3pt solid #e2e8f0; padding: 2pt 0 4pt 8pt; margin: 6pt 0; }
pre { white-space: pre-wrap; font-family: "DejaVu Sans Mono", monospace; font-size: 7.5pt; background: #f1f5f9; padding: 4pt; }
"""


def _sev(s: Severity) -> str:
    return f'<span class="sev" style="background:{SEV_COLOR[s]}">{escape(s.value)}</span>'


def _where(f: Finding) -> str:
    return escape(where(f))


def build_report_html(*, project: Project, findings: list[Finding], fixed_count: int, scans: list[Scan],
                      threat_model: ThreatModel | None, generated_by: str, scope: str) -> str:
    now = datetime.now(UTC)
    by_sev = Counter(f.severity for f in findings)
    kev = sum(1 for f in findings if (f.extra or {}).get("kev"))
    by_engine = Counter(f.engine for f in findings)
    latest_scan: dict[Engine, Scan] = {}
    for s in scans:
        if s.status.value == "succeeded" and s.engine not in latest_scan:
            latest_scan[s.engine] = s

    out = [f"<!doctype html><html><head><meta charset='utf-8'><title>{escape(project.name)} — security report</title>"
           f"<style>{CSS}</style></head><body>"]
    out.append(f"<div class='muted small'>Jovian security report · generated {now:%Y-%m-%d %H:%M} UTC by "
               f"{escape(generated_by)}</div><h1>{escape(project.name)}</h1>")
    if project.description:
        out.append(f"<p class='muted'>{escape(project.description)}</p>")
    meta = [f"Repository: {escape(project.repo_url)}" if project.repo_url else "",
            f"Website: {escape(project.target_url)}" if project.target_url else "", f"Scope: {escape(scope)}"]
    out.append("<p class='small'>" + " · ".join(m for m in meta if m) + "</p>")

    # ----------------------------------------------------------- summary
    out.append("<h2>Summary</h2><div class='cards'>")
    out.append(f"<div class='card'><div class='muted small'>Issues in scope</div><div class='n'>{len(findings)}</div></div>")
    out.append(f"<div class='card'><div class='muted small'>Critical + high</div><div class='n' style='color:#dc2626'>"
               f"{by_sev[Severity.CRITICAL] + by_sev[Severity.HIGH]}</div></div>")
    out.append(f"<div class='card'><div class='muted small'>Known exploited (CISA KEV)</div><div class='n'>{kev}</div></div>")
    out.append(f"<div class='card'><div class='muted small'>Fixed so far</div><div class='n' style='color:#059669'>{fixed_count}</div></div>")
    out.append("</div><table><tr><th>Severity</th><th>Issues</th></tr>")
    for s in SEV_ORDER:
        out.append(f"<tr><td>{_sev(s)}</td><td>{by_sev[s]}</td></tr>")
    out.append("</table>")
    out.append("<h3>Scanners</h3><table><tr><th>Scanner</th><th>Issues in scope</th><th>Last successful scan</th></tr>")
    for engine in [Engine.SAST, Engine.LOGIC, Engine.SCA, Engine.DAST, Engine.THREAT_MODEL]:
        last = latest_scan.get(engine)
        when = f"{last.finished_at:%Y-%m-%d %H:%M} UTC" if last and last.finished_at else "not run"
        out.append(f"<tr><td>{ENGINE_LABEL[engine]}</td><td>{by_engine[engine]}</td><td>{when}</td></tr>")
    out.append("</table>")

    # ----------------------------------------------------------- top issues
    # Same ranking as the "Fix first" tab: merged across scanners, scored, with the reasons.
    active = [f for f in findings if f.status in ACTIVE_FINDING_STATUSES]
    top = prioritize(active)[:TOP_N]
    if top:
        out.append(f"<h2>Fix first: top {len(top)} issues</h2><p class='small muted'>Open issues merged across "
                   "scanners and ranked by risk (0-100): severity, known exploitation (CISA KEV), exploit likelihood "
                   "(EPSS), fix availability, scanner confidence and confirmation by another scanner. "
                   "+ raised the score, − lowered it.</p>")
        for n, issue in enumerate(top, 1):
            d = issue.as_dict()
            f = issue.primary.finding
            engines = ", ".join(ENGINE_LABEL[Engine(e)] for e in d["engines"])
            more = f" and {len(d['locations']) - 1} more" if len(d["locations"]) > 1 else ""
            out.append(f"<div class='issue' style='border-left-color:{SEV_COLOR[f.severity]}'>#{n} · score "
                       f"{d['score']} · {_sev(f.severity)} <b>{escape(d['title'])}</b>"
                       f"<div class='small muted'>{escape(engines)} · {escape(d['where'])}{more}</div>")
            if d["action"]:
                out.append(f"<div class='small'><b>Fix:</b> {escape(d['action'])}</div>")
            elif f.remediation:
                out.append(f"<div class='small'><b>Fix:</b> {escape(f.remediation[:600])}</div>")
            sign = {"up": "+", "down": "−", "info": "·"}
            out.append("<div class='small'>" + "<br>".join(f"{sign[r['effect']]} {escape(r['text'])}"
                                                            for r in d["reasons"]) + "</div></div>")

    # ----------------------------------------------------------- threat model
    if threat_model is not None:
        model = threat_model.model or {}
        out.append(f"<h2>Threat model (version {threat_model.version})</h2>"
                   f"<p>{escape(str(model.get('summary', '')))}</p><p class='small'>"
                   f"{len(model.get('components', []))} components · {len(model.get('flows', []))} data flows · "
                   f"{len(model.get('boundaries', []))} trust boundaries. Threats are listed with the findings below.</p>")
        risky = [f for f in model.get("flows", []) if f.get("authenticated") is False or f.get("encrypted") is False]
        if risky:
            out.append("<h3>Data flows without authentication or encryption</h3><table><tr><th>Flow</th><th>From → to</th><th>Issue</th></tr>")
            for fl in risky:
                issue = ", ".join(i for i in ("no authentication" if fl.get("authenticated") is False else "",
                                              "unencrypted" if fl.get("encrypted") is False else "") if i)
                out.append(f"<tr><td>{escape(str(fl.get('label')))}</td><td>{escape(str(fl.get('source')))} → "
                           f"{escape(str(fl.get('target')))}</td><td>{escape(issue)}</td></tr>")
            out.append("</table>")

    # ----------------------------------------------------------- all findings
    out.append(f"<h2>All issues in scope ({len(findings)})</h2>")
    if len(findings) > MAX_ROWS:
        out.append(f"<p class='muted small'>Showing the first {MAX_ROWS}; export CSV for the full list.</p>")
    out.append("<table><tr><th>Severity</th><th>Issue</th><th>Where</th><th>Scanner</th><th>Status</th></tr>")
    for f in findings[:MAX_ROWS]:
        out.append(f"<tr><td>{_sev(f.severity)}</td><td>{escape(f.title)}<div class='small muted'>{escape(f.rule_id)}</div></td>"
                   f"<td class='where'>{_where(f)}</td><td>{escape(ENGINE_LABEL[f.engine])}</td>"
                   f"<td>{escape(f.status.value.replace('_', ' '))}</td></tr>")
    out.append("</table>")
    out.append("<h2>Method</h2><p class='small'>Findings come from automated scanners: OpenGrep and gitleaks (code), Trivy "
               "(dependencies, with FIRST EPSS and CISA KEV data), ZAP and nuclei (running website, verified domains only) "
               "and AI-assisted STRIDE threat modeling. Automated results can include false positives and miss issues; "
               "statuses reflect the team's triage at the time of the report.</p></body></html>")
    return "".join(out)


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
