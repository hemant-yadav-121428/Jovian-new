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
