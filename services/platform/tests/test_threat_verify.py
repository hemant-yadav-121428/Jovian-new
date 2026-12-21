"""The threat-model loop: threats vs scan results, requirements and tests, and checkable facts."""
import json
import uuid
from pathlib import Path
from types import SimpleNamespace as Row

from conftest import make_project, register

from jovian.models import Finding, Scan, ThreatModel
from jovian.models.enums import Engine, ScanStatus, ScanTrigger, Severity
from jovian.threat_model.guidance import ASVS, GUIDANCE
from jovian.threat_model.schema import CATALOGUE
from jovian.threat_model.verify import check_facts, check_threats, scans_done, test_plan


def _f(engine, cwe=(), severity="high", title="t", **extra):
    return Row(id=uuid.uuid4(), engine=Engine(engine), severity=Severity(severity), title=title, cwe=list(cwe),
               location={"kind": "file", "path": "a.js", "line_start": 1}, extra=extra)


def _threat(kind, **kw):
    return _f("threat_model", threat_type=kind, **kw)


def _state(kind, findings=(), done=()):
    return check_threats([_threat(kind)], findings, set(done))[0]["state"]


# --------------------------------------------------------------------------- guidance
def test_every_threat_type_has_guidance_with_real_requirements():
    official = json.loads((Path(__file__).parent / "fixtures" / "asvs_5.0.0_levels.json").read_text())
    assert set(GUIDANCE) == set(CATALOGUE)
    for kind, g in GUIDANCE.items():
        assert g.asvs and g.test and set(g.asvs) <= set(ASVS), kind
        assert g.seen_by <= {"sast", "sca", "dast", "dast_active", "logic"}, kind
    assert {i: level for i, (level, _) in ASVS.items()} == {i: official.get(i) for i in ASVS}


# --------------------------------------------------------------------------- states
def test_states():
    assert _state("injection", [_f("sast", ["CWE-89: SQL Injection"])]) == "found"
    assert _state("insecure-direct-object-reference", [_f("logic", ["CWE-639"], suspected=True)]) == "suspected"
    assert _state("injection", done=["sast"]) == "not_found"
    assert _state("injection", done=["sca"]) == "not_tested"
    assert _state("single-point-of-failure", done=["sast", "dast", "logic"]) == "manual"


def test_only_a_scan_that_can_see_it_counts_as_a_test():
    # The code scan and a passive website scan say nothing about who may access what.
    for kind in ("insecure-direct-object-reference", "broken-access-control", "mass-assignment"):
        assert _state(kind, done=["sast", "dast", "sca"]) == "not_tested"
        assert _state(kind, done=["logic"]) == "not_found"
    assert _state("server-side-request-forgery", done=["dast"]) == "not_tested"  # passive scan
    # Nothing we run looks at the app's internal connections.
    assert _state("unencrypted-transit", [_f("sast", ["CWE-319"])], ["sast", "dast"]) == "manual"


def test_what_is_not_evidence():
    assert _state("injection", [_f("sca", ["CWE-89"])]) != "found"  # a library's CVE is another flaw
    assert _state("injection", [_f("sast", ["CWE-89"], ai_triage={"verdict": "false_positive"})]) != "found"
    assert _state("supply-chain-compromise", [_f("sca", kind="license")], ["sca"]) == "not_found"
    assert _state("supply-chain-compromise", [_f("sca", malicious=True)]) == "found"


def test_firm_evidence_comes_first_and_scan_mode_matters():
    check = check_threats([_threat("open-redirect")], [
        _f("logic", ["CWE-601"], "critical", "guess", suspected=True), _f("sast", ["CWE-601"], "low", "hit")], set())[0]
    assert [e["title"] for e in check["evidence"]] == ["hit", "guess"] and check["state"] == "found"

    def scan(mode, status="succeeded"):
        return Row(engine=Engine.DAST, status=ScanStatus(status), config={"mode": mode})

    assert scans_done([scan("passive"), scan("active", "failed")]) == {"dast"}
    assert scans_done([scan("active")]) == {"dast", "dast_active"}


# --------------------------------------------------------------------------- facts
MODEL = {"components": [
    {"id": "user", "name": "User", "type": "user"},
    {"id": "web", "name": "Web", "type": "web_app", "technology": "Node.js, Express 4"},
    {"id": "db", "name": "DB", "type": "database", "technology": "MongoDB 7"}],
    "flows": [{"id": "browse", "source": "user", "target": "web", "label": "Browse", "encrypted": True},
              {"id": "query", "source": "web", "target": "db", "label": "Query", "encrypted": True}]}


def _sbom(*items):
    return {"components": [{"name": n, "version": v} for n, v in items]}


def _facts(sbom=None, url=None, model=MODEL):
    return [(f["result"], f["element"]) for f in check_facts(model, sbom, url)]


def test_technology_is_checked_against_the_sbom():
    # The MongoDB driver's version (2.x) isn't the database's version (7), so it doesn't contradict it.
    assert _facts(_sbom(("express", "4.18.2"), ("mongodb", "2.2.36"))) == [("confirmed", "db"), ("confirmed", "web")]
    assert ("mismatch", "web") in _facts(_sbom(("express", "5.0.0"), ("mongodb", "6.0.0")))
    assert ("mismatch", "db") in _facts(_sbom(("express", "4.18.2")))
    assert ("missing", None) in _facts(_sbom(("express", "4.18.2"), ("mongodb", "6.0.0"), ("ioredis", "5.0.0")))
    assert _facts(None) == []  # nothing to compare with, so nothing is claimed


def test_encryption_claims_are_checked_only_where_we_know():
    assert _facts(url="http://app.test/") == [("mismatch", "browse")]  # not the database flow: we can't see it
    assert _facts(url="https://app.test/") == [("confirmed", "browse")]
    unknown = {**MODEL, "flows": [{**MODEL["flows"][0], "encrypted": None}]}
    assert _facts(url="https://app.test/", model=unknown) == [("missing", "browse")]


def test_plan_escapes_titles():
    checks = check_threats([_threat("injection", title="Bad <img src=x>\n# heading [x](http://evil)")], [], set())
    plan = test_plan("Shop", checks)
    assert "<img" not in plan and "\n# heading" not in plan and r"\[x\](http" in plan
    assert "V1.2.4 (level 1)" in plan and "Not tested yet" in plan


# --------------------------------------------------------------------------- API
def test_verification_endpoint(db):
    client, body = register()
    project = make_project(client)
    pid = uuid.UUID(project["id"])
    url = f"/api/v1/projects/{pid}/threat-model"
    assert client.get(f"{url}/verification").status_code == 404
    assert client.get(f"{url}/test-plan.md").status_code == 404
    db.add(ThreatModel(project_id=pid, version=1, source="ai", model={"name": "Shop", **MODEL}))
    db.add(Finding(project_id=pid, engine=Engine.THREAT_MODEL, rule_id="tm.injection", title="SQL injection",
                   severity=Severity.HIGH, fingerprint="a", extra={"threat_type": "injection"}))
    db.add(Finding(project_id=pid, engine=Engine.SAST, rule_id="CWE-89", title="Query from input", cwe=["CWE-89"],
                   severity=Severity.HIGH, fingerprint="b", location={"kind": "file", "path": "a.js", "line_start": 3}))
    db.add(Scan(project_id=pid, engine=Engine.SCA, status=ScanStatus.SUCCEEDED, trigger=ScanTrigger.MANUAL, config={},
                requested_by_id=uuid.UUID(body["user"]["id"]), artifacts={"sbom": _sbom(("express", "4.1.0"))}))
    db.commit()
    out = client.get(f"{url}/verification").json()
    threat = out["threats"][0]
    assert threat["state"] == "found" and threat["evidence"][0]["where"] == "a.js:3"
    assert out["has_sbom"] and not out["has_website_scan"] and len(out["facts"]) == 2
    plan = client.get(f"{url}/test-plan.md")
    assert plan.status_code == 200 and "Query from input" in plan.text
    assert "attachment" in plan.headers["content-disposition"]
    stranger, _ = register()
    assert stranger.get(f"{url}/verification").status_code == 404
    assert stranger.get(f"{url}/test-plan.md").status_code == 404
