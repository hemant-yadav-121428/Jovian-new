import json
import uuid
from pathlib import Path

from conftest import make_project, register, run_demo_scan
from sqlalchemy import select

from jovian.config import get_settings
from jovian.models import AuditEvent, Scan, ScanFinding
from jovian.models.enums import ScanStatus
from jovian.scans import events
from jovian.scans.runner import execute_scan

ALL = ["demo.sql-injection", "demo.hardcoded-secret", "demo.vulnerable-package"]


def _findings(client, project_id, **params):
    return client.get(f"/api/v1/projects/{project_id}/findings", params=params).json()


def test_demo_scan_runs_end_to_end(db):
    client, _ = register()
    project = make_project(client)
    scan = run_demo_scan(client, project["id"])

    assert scan["status"] == "succeeded"
    assert scan["progress"] == 100
    assert scan["summary"]["total"] == 3 and scan["summary"]["new"] == 3
    assert scan["started_at"] and scan["finished_at"]
    page = _findings(client, project["id"])
    assert page["total"] == 3
    assert page["items"][0]["severity"] == "critical"  # most severe first
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "scan.start")) is not None
    # The per-scan workspace is removed afterwards.
    assert not (Path(get_settings().workspace_dir) / scan["id"]).exists()


def test_rescan_tracks_fixed_and_new():
    client, _ = register()
    project = make_project(client)
    run_demo_scan(client, project["id"], findings=ALL)
    second = run_demo_scan(client, project["id"], findings=ALL[:2])

    assert second["summary"] == {"total": 2, "new": 0, "reopened": 0, "fixed": 1,
                                 "by_severity": {"high": 1, "medium": 1}, "kept_open": 0}
    fixed = _findings(client, project["id"], status="fixed")["items"]
    assert [f["rule_id"] for f in fixed] == ["demo.CVE-2099-0001"]
    assert fixed[0]["fixed_at"] is not None
    assert _findings(client, project["id"], status="open")["total"] == 2


def test_fixed_finding_reopens_when_seen_again():
    client, _ = register()
    project = make_project(client)
    run_demo_scan(client, project["id"], findings=ALL)
    run_demo_scan(client, project["id"], findings=ALL[:2])
    third = run_demo_scan(client, project["id"], findings=ALL)
    assert third["summary"]["reopened"] == 1
    assert _findings(client, project["id"], status="fixed")["total"] == 0


def test_triage_decisions_survive_rescans():
    client, _ = register()
    project = make_project(client)
    run_demo_scan(client, project["id"])
    secret = next(f for f in _findings(client, project["id"])["items"] if f["rule_id"] == "demo.hardcoded-secret")

    r = client.patch(f"/api/v1/findings/{secret['id']}", json={"status": "false_positive"})
    assert r.status_code == 422  # reason required
    r = client.patch(f"/api/v1/findings/{secret['id']}",
                     json={"status": "false_positive", "status_reason": "Test fixture key"})
    assert r.status_code == 200
    assert client.patch(f"/api/v1/findings/{secret['id']}", json={"status": "fixed"}).status_code == 422

    run_demo_scan(client, project["id"])
    again = client.get(f"/api/v1/findings/{secret['id']}").json()
    assert again["status"] == "false_positive"
    assert again["status_reason"] == "Test fixture key"


def test_scan_diff_filters():
    client, _ = register()
    project = make_project(client)
    run_demo_scan(client, project["id"], findings=ALL[:1])
    second = run_demo_scan(client, project["id"], findings=ALL[:2])
    assert _findings(client, project["id"], scan_id=second["id"])["total"] == 2
    new = _findings(client, project["id"], scan_id=second["id"], new_only=True)["items"]
    assert [f["rule_id"] for f in new] == ["demo.hardcoded-secret"]


def test_failed_scan_records_error_and_keeps_findings():
    client, _ = register()
    project = make_project(client)
    run_demo_scan(client, project["id"])
    failed = run_demo_scan(client, project["id"], fail=True)
    assert failed["status"] == "failed"
    assert "demo scanner failure" in failed["error"]
    assert _findings(client, project["id"], status="open")["total"] == 3  # nothing marked fixed


def test_unavailable_engine_rejected():
    client, _ = register()
    project = make_project(client)
    r = client.post(f"/api/v1/projects/{project['id']}/scans", json={"engine": "sast"})
    assert r.status_code == 422
    assert client.post(f"/api/v1/projects/{project['id']}/scans", json={"engine": "bogus"}).status_code == 422


def test_cancel_queued_scan(monkeypatch, db):
    from jovian.worker import celery_app

    monkeypatch.setattr(celery_app.run_scan, "delay", lambda *_: None)  # leave it queued
    client, _ = register()
    project = make_project(client)
    scan = client.post(f"/api/v1/projects/{project['id']}/scans", json={"engine": "demo"}).json()
    assert scan["status"] == "queued"

    r = client.post(f"/api/v1/scans/{scan['id']}/cancel")
    assert r.json()["status"] == "cancelled"
    assert client.post(f"/api/v1/scans/{scan['id']}/cancel").status_code == 409

    execute_scan(scan["id"])  # a late worker delivery must not resurrect it
    assert db.get(Scan, uuid.UUID(scan["id"])).status == ScanStatus.CANCELLED


def test_running_scan_stops_when_cancel_requested(monkeypatch, db):
    from jovian.worker import celery_app

    monkeypatch.setattr(celery_app.run_scan, "delay", lambda *_: None)
    client, _ = register()
    project = make_project(client)
    scan = client.post(f"/api/v1/projects/{project['id']}/scans", json={"engine": "demo"}).json()
    events.request_cancel(scan["id"])  # as if requested while running
    execute_scan(scan["id"])
    row = db.get(Scan, uuid.UUID(scan["id"]))
    assert row.status == ScanStatus.CANCELLED
    assert db.scalar(select(ScanFinding).where(ScanFinding.scan_id == row.id)) is None


def test_duplicate_delivery_runs_once(db):
    client, _ = register()
    project = make_project(client)
    scan = run_demo_scan(client, project["id"])
    execute_scan(scan["id"])  # second delivery of the same task
    links = db.scalars(select(ScanFinding).where(ScanFinding.scan_id == uuid.UUID(scan["id"]))).all()
    assert len(links) == 3


def test_events_stream_for_finished_scan():
    client, _ = register()
    project = make_project(client)
    scan = run_demo_scan(client, project["id"])
    with client.stream("GET", f"/api/v1/scans/{scan['id']}/events") as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        body = "".join(r.iter_text())
    data = json.loads(body.split("data: ", 1)[1].split("\n", 1)[0])
    assert data["status"] == "succeeded" and data["progress"] == 100


def test_engines_lists_available_scanners():
    client, _ = register()
    engines = client.get("/api/v1/engines").json()
    assert "demo" in engines
    assert "threat_model" not in engines  # needs an AI key; tests never have one


def test_findings_summary():
    client, _ = register()
    project = make_project(client)
    run_demo_scan(client, project["id"])
    run_demo_scan(client, project["id"], findings=ALL[:2])  # one becomes fixed
    s = client.get(f"/api/v1/projects/{project['id']}/findings/summary").json()
    assert s["active_total"] == 2
    assert s["active_by_severity"] == {"high": 1, "medium": 1}
    assert s["active_by_engine"] == {"demo": 2}
    assert s["by_status"] == {"open": 2, "fixed": 1}
    assert s["known_exploited"] == 0
    outsider, _ = register()
    assert outsider.get(f"/api/v1/projects/{project['id']}/findings/summary").status_code == 404


def test_findings_trend(db):
    from datetime import UTC, datetime, timedelta

    from jovian.models import Finding

    client, _ = register()
    project = make_project(client)
    run_demo_scan(client, project["id"], findings=ALL)
    run_demo_scan(client, project["id"], findings=ALL[:2])  # the critical one is fixed now
    now = datetime.now(UTC)
    for f in db.query(Finding).all():  # pretend everything was found 30 days ago, fixed 10 days ago
        f.first_seen_at = now - timedelta(days=30)
        if f.fixed_at:
            f.fixed_at = now - timedelta(days=10)
    db.commit()

    points = client.get(f"/api/v1/projects/{project['id']}/findings/trend", params={"days": 42}).json()
    assert len(points) == 7 and points[-1]["date"] == now.date().isoformat()
    by_age = {7 * (len(points) - 1 - i): p for i, p in enumerate(points)}  # days ago -> point
    assert sum(by_age[42][s] for s in ("critical", "high", "medium", "low", "info")) == 0  # before first seen
    assert by_age[14]["critical"] == 1 and by_age[14]["high"] == 1  # all open
    assert by_age[0]["critical"] == 0 and by_age[0]["high"] == 1 and by_age[0]["medium"] == 1  # critical fixed


def test_hide_ai_dismissed_keeps_unreviewed_findings(db):
    from jovian.models import Finding

    client, _ = register()
    project = make_project(client)
    run_demo_scan(client, project["id"], findings=ALL)
    confirmed, dismissed, unreviewed = sorted(db.query(Finding).all(), key=lambda f: f.rule_id)
    confirmed.extra = {**confirmed.extra, "ai_triage": {"verdict": "true_positive"}}
    dismissed.extra = {**dismissed.extra, "ai_triage": {"verdict": "false_positive"}}
    db.commit()  # the third was never reviewed by the AI

    url = f"/api/v1/projects/{project['id']}/findings"
    shown = {f["rule_id"] for f in client.get(url, params={"hide_ai_dismissed": "true"}).json()["items"]}
    assert shown == {confirmed.rule_id, unreviewed.rule_id}
    assert len(client.get(url).json()["items"]) == 3  # off by default in the API (exports, integrations)
    summary = client.get(f"{url}/summary").json()
    assert summary["ai_dismissed"] == 1 and summary["active_total"] == 3

