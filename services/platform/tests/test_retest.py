"""Retest: the four answers, what must be supplied again, and when "not reported" really means gone."""
import uuid
from types import SimpleNamespace as Row

import pytest
from conftest import make_project, register, run_demo_scan

from jovian.dast.scanner import _unseen_check
from jovian.findings.ingest import ingest_findings
from jovian.models import Finding, Project, Scan
from jovian.models.enums import Engine, FindingStatus, ScanStatus, ScanTrigger, Severity
from jovian.scanners.base import FindingData
from jovian.scans.retest import judge, scope_guard

SQLI, SECRET = "demo.sql-injection", "demo.hardcoded-secret"


def _project():
    client, body = register()
    return client, make_project(client), body["user"]["id"]


def _finding(client, project, rule, **params):
    items = client.get(f"/api/v1/projects/{project['id']}/findings", params=params).json()["items"]
    return next(f for f in items if f["rule_id"] == rule)


def _retest(client, finding, **body):
    r = client.post(f"/api/v1/findings/{finding['id']}/retest", json=body)
    assert r.status_code == 202, r.text
    return client.get(f"/api/v1/scans/{r.json()['id']}").json()


# --------------------------------------------------------------------------- through the API
def test_retest_reruns_the_same_scan_and_records_the_answer(db):
    client, project, _ = _project()
    run_demo_scan(client, project["id"], findings=[SQLI, SECRET])
    finding = _finding(client, project, SQLI)
    scan = _retest(client, finding)
    assert scan["config"] == {"findings": [SQLI, SECRET], "retest_of": finding["id"]}  # same settings
    assert scan["summary"]["retest"]["result"] == "still_present"

    # The fix: what the scanner reports now is changed behind its back.
    row = db.get(Scan, uuid.UUID(scan["id"]))
    row.config = {**row.config, "findings": [SECRET]}
    db.commit()
    fixed = _retest(client, finding)
    assert fixed["summary"]["retest"]["result"] == "not_found"
    assert _finding(client, project, SQLI, status="fixed")["id"] == finding["id"]

    info = client.get(f"/api/v1/findings/{finding['id']}/retests").json()
    assert info["possible"] and [h["result"] for h in info["history"]] == ["not_found", "still_present"]


def test_only_the_retest_endpoint_can_mark_a_scan_as_a_retest():
    client, project, _ = _project()
    run_demo_scan(client, project["id"], findings=[SQLI])
    finding = _finding(client, project, SQLI)
    scan = run_demo_scan(client, project["id"], findings=[SQLI], retest_of=finding["id"])
    assert "retest_of" not in scan["config"] and "retest" not in scan["summary"]


def test_retest_needs_access_and_a_retestable_finding(db):
    client, project, _ = _project()
    run_demo_scan(client, project["id"], findings=[SQLI])
    finding = _finding(client, project, SQLI)
    stranger, _ = register()
    assert stranger.post(f"/api/v1/findings/{finding['id']}/retest", json={}).status_code == 404
    assert stranger.get(f"/api/v1/findings/{finding['id']}/retests").status_code == 404

    row = db.get(Finding, uuid.UUID(finding["id"]))
    row.engine = Engine.THREAT_MODEL
    db.commit()
    r = client.post(f"/api/v1/findings/{finding['id']}/retest", json={})
    assert r.status_code == 422 and "threat" in r.text.lower()


def test_what_was_never_stored_must_be_given_again(db):
    client, project, _ = _project()
    run_demo_scan(client, project["id"], findings=[SQLI])
    finding = _finding(client, project, SQLI)
    url = f"/api/v1/findings/{finding['id']}/retest"
    row = db.get(Finding, uuid.UUID(finding["id"]))
    row.extra = {"authenticated": True}
    db.commit()
    assert client.get(f"{url}s").json()["needs"] == ["login"]
    r = client.post(url, json={})
    assert r.status_code == 422 and "logged in" in r.text

    row.extra = {}
    scan = db.get(Scan, row.last_seen_scan_id)
    scan.config = {"source": {"type": "upload", "upload_id": str(uuid.uuid4())}}
    db.commit()
    r = client.post(url, json={})
    assert r.status_code == 422 and "upload the fixed code" in r.text


def test_a_second_retest_waits_for_the_first(db, monkeypatch):
    from jovian.worker import celery_app

    client, project, _ = _project()
    run_demo_scan(client, project["id"], findings=[SQLI])
    finding = _finding(client, project, SQLI)
    monkeypatch.setattr(celery_app.run_scan, "delay", lambda *_: None)  # stays queued
    url = f"/api/v1/findings/{finding['id']}/retest"
    assert client.post(url, json={}).status_code == 202
    assert client.post(url, json={}).status_code == 409


# --------------------------------------------------------------------------- code scans: same code?
def _scan(db, project, user, source, **config):
    s = Scan(project_id=uuid.UUID(project["id"]), engine=Engine.SAST, status=ScanStatus.RUNNING,
             trigger=ScanTrigger.MANUAL, requested_by_id=uuid.UUID(user), config={"source": source, **config})
    db.add(s)
    db.flush()
    return s


def _hit(line="query(x)", path="a.js"):
    return FindingData(rule_id="CWE-89", title="SQLi", severity=Severity.HIGH, snippet=line,
                       location={"kind": "file", "path": path, "line_start": 1})


REPO = {"type": "repo", "url": "https://github.com/a/app", "branch": None}


@pytest.mark.parametrize("source, closed", [
    ({"type": "repo", "url": "https://github.com/a/app.git", "branch": None}, True),  # the same repository
    ({"type": "repo", "url": "https://github.com/b/other", "branch": None}, False),
    ({"type": "repo", "url": "https://github.com/a/app", "branch": "feature"}, False),
])
def test_scanning_other_code_does_not_close_findings(db, source, closed):
    """A scan of another repository or branch used to mark everything as fixed."""
    _, project, user = _project()
    row = db.get(Project, uuid.UUID(project["id"]))
    first = _scan(db, project, user, REPO)
    ingest_findings(db, first, [_hit()], partial=False)
    second = _scan(db, project, user, source)
    summary = ingest_findings(db, second, [], partial=False, keep_open=scope_guard(db, second, row))
    assert (summary.fixed, summary.kept_open) == ((1, 0) if closed else (0, 1))


def test_changed_code_with_the_same_problem_is_not_called_fixed(db):
    _, project, user = _project()
    first = _scan(db, project, user, REPO)
    ingest_findings(db, first, [_hit("query(x)")], partial=False)
    old = db.query(Finding).filter(Finding.project_id == first.project_id).one()
    again = _scan(db, project, user, REPO, retest_of=str(old.id))
    ingest_findings(db, again, [_hit("query(y)"), _hit("query(x)", "other.js")], partial=False)
    verdict = judge(db, again, lambda f: None)
    assert verdict["result"] == "changed" and "a.js" in verdict["detail"]
    inconclusive = judge(db, again, lambda f: "the scan ran out of time")
    assert inconclusive["result"] == "inconclusive" and "ran out of time" in inconclusive["detail"]


def test_same_commit_cannot_be_a_fix(db):
    """The scanner's rules changed, the code didn't: neither the finding nor the report may call that a fix."""
    from jovian.scans.retest import same_code

    _, project, user = _project()
    first = _scan(db, project, user, REPO)
    first.artifacts = {"source": {"commit": "aaa"}}
    ingest_findings(db, first, [_hit()], partial=False)
    old = db.query(Finding).filter(Finding.project_id == first.project_id).one()
    again = _scan(db, project, user, REPO, retest_of=str(old.id))
    ingest_findings(db, again, [], partial=False, same_code=same_code(db, "aaa"))
    assert "not a fix" in old.status_reason
    assert judge(db, again, lambda f: None, same_code(db, "aaa"))["result"] == "inconclusive"
    assert judge(db, again, lambda f: None, same_code(db, "bbb"))["result"] == "not_found"


def test_retest_of_another_projects_finding_is_ignored(db):
    _, project, user = _project()
    _, other, _ = _project()
    foreign = Finding(project_id=uuid.UUID(other["id"]), engine=Engine.SAST, rule_id="r", title="t",
                      severity=Severity.LOW, fingerprint="x", status=FindingStatus.OPEN)
    db.add(foreign)
    db.flush()
    assert judge(db, _scan(db, project, user, REPO, retest_of=str(foreign.id)), lambda f: None) is None


def test_scan_records_which_code_it_read(monkeypatch, db):
    from jovian.scanners import registry
    from jovian.scanners.trivy_sca import TrivyScanner
    from jovian.scans import runner
    from jovian.sources import COMMIT_FILE

    def fake_clone(url, dest, *, branch=None, token=None):
        dest.mkdir(parents=True)
        (dest.parent / COMMIT_FILE).write_text("abc123")
        return dest

    monkeypatch.setattr(runner, "clone_repo", fake_clone)
    monkeypatch.setattr(registry, "trivy_available", lambda: True)
    monkeypatch.setattr(TrivyScanner, "run", lambda self, t, c: Row(
        findings=[], artifacts={}, partial=False, keep_open=None, warnings=[]))
    client, project, _ = _project()
    client.patch(f"/api/v1/projects/{project['id']}", json={"repo_url": "https://github.com/a/app"})
    scan = client.post(f"/api/v1/projects/{project['id']}/scans", json={"engine": "sca"}).json()
    row = db.get(Scan, uuid.UUID(scan["id"]))
    assert row.status == ScanStatus.SUCCEEDED, row.error
    assert row.artifacts["source"]["commit"] == "abc123" and row.artifacts["source"]["url"].startswith("https://")


# --------------------------------------------------------------------------- website scans
def _web(rule="zap.40018", url="https://app.test/search", scope="page", **extra):
    return Row(rule_id=rule, location={"kind": "url", "url": url}, extra={"scope": scope, **extra})


def test_website_scan_only_closes_what_it_really_looked_at():
    pages = ["https://app.test/", "https://app.test/search?q=1"]
    full = _unseen_check("https://app.test", "active", False, pages, {})
    assert full(_web()) is None
    assert "another site" in full(_web(url="https://other.test/search"))
    assert "didn't reach" in full(_web(url="https://app.test/account"))
    assert "logged in" in full(_web(authenticated=True))
    assert _unseen_check("https://app.test", "active", True, pages, {})(_web(authenticated=True)) is None
    assert "active scan" in _unseen_check("https://app.test", "passive", False, pages, {})(_web())
    cut = _unseen_check("https://app.test", "active", False, pages, {"zap_time_limit_reached": True})
    assert "out of time" in cut(_web())
    assert cut(_web("zap.10038", scope="site")) is None  # a site-wide header shows on any page
    slow = _unseen_check("https://app.test", "active", False, pages, {"nuclei_time_limit_reached": True})
    assert "nuclei" in slow(_web("nuclei.git-config", scope=None))

