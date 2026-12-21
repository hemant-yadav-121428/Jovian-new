"""Exports: CSV (formula-safe), SARIF 2.1.0, HTML (escaped, CSP) and PDF (no external fetches)."""
import csv
import io
import json

from conftest import make_project, new_client, register, run_demo_scan

from jovian.reports import pdf as pdf_module

ALL = ["demo.sql-injection", "demo.hardcoded-secret", "demo.vulnerable-package"]


def _setup():
    client, _ = register()
    project = make_project(client, "Shop <script>alert(1)</script>")
    run_demo_scan(client, project["id"], findings=ALL)
    return client, project


def test_csv_export_is_formula_safe_and_filtered():
    client, project = _setup()
    findings = client.get(f"/api/v1/projects/{project['id']}/findings").json()["items"]
    target = next(f for f in findings if f["rule_id"] == "demo.sql-injection")
    client.patch(f"/api/v1/findings/{target['id']}",
                 json={"status": "false_positive", "status_reason": "=HYPERLINK(\"http://evil\")"})

    r = client.get(f"/api/v1/projects/{project['id']}/findings/export.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"] and ".csv" in r.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(r.text.lstrip("﻿"))))
    assert len(rows) == 2  # default scope: open + triaged (the false positive is excluded)

    r = client.get(f"/api/v1/projects/{project['id']}/findings/export.csv", params={"status": "false_positive"})
    row = next(csv.DictReader(io.StringIO(r.text.lstrip("﻿"))))
    assert row["status_reason"].startswith("'=")  # neutralised: Excel won't run it as a formula
    assert row["where"] == "app/users.py:42"


def test_sarif_export_structure():
    client, project = _setup()
    r = client.get(f"/api/v1/projects/{project['id']}/findings/export.sarif")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/sarif+json")
    sarif = json.loads(r.text)
    assert sarif["version"] == "2.1.0" and len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Jovian demo"
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    assert rules["demo.CVE-2099-0001"]["properties"]["security-severity"] == "9.5"
    by_rule = {res["ruleId"]: res for res in run["results"]}
    sqli = by_rule["demo.sql-injection"]
    assert sqli["level"] == "error"
    assert sqli["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/users.py"
    assert sqli["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
    assert len(sqli["partialFingerprints"]["jovianFingerprint/v1"]) == 64
    pkg = by_rule["demo.CVE-2099-0001"]["locations"][0]
    assert pkg["logicalLocations"][0]["name"] == "examplelib@1.0.0"


def test_html_report_escapes_content_and_blocks_scripts():
    client, project = _setup()
    r = client.get(f"/api/v1/projects/{project['id']}/report.html")
    assert r.status_code == 200
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text
    assert r.headers["content-security-policy"].startswith("default-src 'none'")
    assert "Fix first" in r.text and "SQL query built from user input" in r.text


def test_every_engine_can_appear_in_the_report():
    from jovian.models.enums import Engine

    assert set(pdf_module.ENGINE_LABEL) == set(Engine)  # a missing label crashed the report


def test_references_use_official_ids():
    from pathlib import Path

    from jovian.reports.standards import ASVS_FOR, WSTG
    from jovian.threat_model.guidance import ASVS

    assert set(ASVS_FOR.values()) <= set(ASVS)
    official = json.loads((Path(__file__).parent / "fixtures" / "wstg_4.2.json").read_text())
    assert set(WSTG.values()) <= set(official)
    assert "SQL Injection" in official[WSTG[89]] and "Insecure Direct Object" in official[WSTG[639]]
    assert "Cross Site Request Forgery" in official[WSTG[352]] and "Clickjacking" in official[WSTG[1021]]


def test_steps_never_print_an_odd_package_name_as_a_command():
    from types import SimpleNamespace as Row

    from jovian.reports.standards import how_to_check

    def steps(name):
        return " ".join(how_to_check(Row(extra={}, cwe=[], location={
            "kind": "package", "ecosystem": "npm", "name": name, "version": "1.0", "manifest": "package-lock.json"})))

    assert "npm ls @scope/lib" in steps("@scope/lib")
    for odd in ("x; rm -rf ~", "$(id)", "--prefix=/etc", "a b"):
        assert "npm ls" not in steps(odd)


def _report_project(db):
    """A project with a bit of everything the report shows."""
    import uuid
    from datetime import UTC, datetime, timedelta

    from jovian.models import Finding, Scan
    from jovian.models.enums import Engine, FindingStatus, ScanStatus, ScanTrigger, Severity

    client, body = register()
    project = make_project(client, "Shop")
    pid, now = uuid.UUID(project["id"]), datetime.now(UTC)

    def scan(engine, config=None, artifacts=None, summary=None, days=0):
        s = Scan(project_id=pid, engine=engine, status=ScanStatus.SUCCEEDED, trigger=ScanTrigger.MANUAL,
                 requested_by_id=uuid.UUID(body["user"]["id"]), config=config or {}, artifacts=artifacts or {},
                 summary=summary or {}, started_at=now - timedelta(days=days, minutes=5),
                 finished_at=now - timedelta(days=days))
        db.add(s)
        return s

    def finding(engine, title, severity=Severity.HIGH, status=FindingStatus.OPEN, reason=None, **kw):
        f = Finding(project_id=pid, engine=engine, rule_id=f"r.{title}", title=title, severity=severity,
                    status=status, status_reason=reason, fingerprint=title,
                    fixed_at=now if status == FindingStatus.FIXED else None, **kw)
        db.add(f)
        db.flush()
        return f

    repo = {"type": "repo", "url": "https://github.com/a/shop", "branch": "main", "commit": "0123456789abcdef"}
    scan(Engine.SAST, artifacts={"source": repo}, days=45)
    scan(Engine.DAST, {"target": "https://shop.test/", "mode": "passive", "max_minutes": 20}, {"authenticated": False},
         {"warnings": ["The scan reached its time limit."]})
    sqli = finding(Engine.SAST, "Query built from input", cwe=["CWE-89"], evidence="db.query(q)",
                   description="Why it is bad", remediation="Use parameters",
                   location={"kind": "file", "path": "app/db.js", "line_start": 7})
    scan(Engine.SAST, {"retest_of": str(sqli.id)}, {"source": repo}, days=40, summary={"retest": {
        "finding_id": str(sqli.id), "result": "still_present", "detail": "The scan reported it again."}})
    finding(Engine.LOGIC, "Missing owner check", cwe=["CWE-639"], extra={"suspected": True, "review": "ai-logic"},
            location={"kind": "file", "path": "app/users.js", "line_start": 3})
    finding(Engine.DAST, "Search", cwe=["CWE-89"],
            location={"kind": "url", "method": "GET", "url": "https://shop.test/find"},
            extra={"exchange": {"request": {"headers": "GET /find?q=x", "body": ""},
                                "response": {"headers": "HTTP/1.1 500", "body": "<b>syntax error</b>"}}})
    finding(Engine.SAST, "Old bug", status=FindingStatus.FIXED, reason="Fixed: not seen by the latest full scan")
    finding(Engine.SAST, "We live with it", status=FindingStatus.ACCEPTED_RISK, reason="Internal tool only")
    db.commit()
    return client, project


def test_report_reads_like_a_report_and_admits_its_limits(db):
    client, project = _report_project(db)
    html = client.get(f"/api/v1/projects/{project['id']}/report.html").text
    # What was tested, exactly.
    assert "commit 0123456789ab" in html and "https://shop.test/ · passive · not logged in" in html
    # What it can't tell.
    for gap in ("No human tester has verified them", "not yet reviewed by a person", "website scan was passive",
                "without a login", "dependencies were not checked", "The scan reached its time limit", "days ago"):
        assert gap in html, gap
    # An issue in full: evidence, references, how to check, fix, retest.
    for part in ("J-01", "db.query(q)", "WSTG-INPV-05", "ASVS V1.2.4", "Open app/db.js, line 7 (commit 0123456789ab)",
                 "Use parameters", "Still there"):
        assert part in html, part
    assert "a person has to confirm it" in html  # the AI's suspicion isn't stated as fact
    assert "&lt;b&gt;syntax error&lt;/b&gt;" in html and "<b>syntax error</b>" not in html
    # Decisions and fixes are shown, not hidden.
    assert "Internal tool only" in html and "Old bug" in html
    assert "All open findings, plus closed and accepted ones" in html


def test_a_filtered_report_says_so(db):
    client, project = _report_project(db)
    url = f"/api/v1/projects/{project['id']}/report.html"
    html = client.get(url, params={"engine": "dast", "severity": "high"}).text
    assert "Partial: scans: dast; severity: high" in html
    assert "Query built from input" not in html and "Internal tool only" not in html
    only_fixed = client.get(url, params={"status": "fixed"}).text
    assert "Old bug" in only_fixed and "No open issues." in only_fixed


def test_summary_report_leaves_out_the_details(db):
    client, project = _report_project(db)
    url = f"/api/v1/projects/{project['id']}/report"
    html = client.get(f"{url}.html", params={"summary_only": "true"}).text
    assert "What these results can" in html and "J-01" in html  # limits stay in, whoever reads it
    assert "db.query(q)" not in html and "Appendix" not in html
    assert client.get(f"{url}.pdf", params={"summary_only": "true"}).content.startswith(b"%PDF")


def test_empty_project_report_does_not_claim_safety():
    client, _ = register()
    project = make_project(client)
    html = client.get(f"/api/v1/projects/{project['id']}/report.html").text
    assert "No scan has completed yet" in html and "the source code was not checked" in html


def test_pdf_report_renders_without_fetching(monkeypatch):
    fetched = []
    real = pdf_module._no_fetch_fetcher

    def spying_fetcher():
        fetcher = real()
        original = fetcher.fetch

        def fetch(url, *a, **k):
            fetched.append(url)
            return original(url, *a, **k)

        fetcher.fetch = fetch
        return fetcher

    monkeypatch.setattr(pdf_module, "_no_fetch_fetcher", spying_fetcher)
    client, project = _setup()
    r = client.get(f"/api/v1/projects/{project['id']}/report.pdf")
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF") and len(r.content) > 5000
    # Even an injected external image would go through the blocking fetcher.
    out = pdf_module.render_pdf('<img src="http://169.254.169.254/latest/meta-data"><img src="file:///etc/passwd">')
    assert out.startswith(b"%PDF")
    assert fetched == ["http://169.254.169.254/latest/meta-data", "file:///etc/passwd"]  # attempted, refused


def test_exports_require_access():
    _, project = _setup()
    outsider, _ = register()
    for path in ("findings/export.csv", "findings/export.sarif", "report.html", "report.pdf"):
        assert outsider.get(f"/api/v1/projects/{project['id']}/{path}").status_code == 404
        assert new_client().get(f"/api/v1/projects/{project['id']}/{path}").status_code == 401
