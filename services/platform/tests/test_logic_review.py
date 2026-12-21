"""AI logic-flaw review: validation/dedup, the scanner flow (AI stubbed), and threat-model hints."""
import io
import json
import zipfile

import pytest
from conftest import make_project, register

from jovian.ai.gateway import AIResponse
from jovian.config import get_settings
from jovian.logic_review.pipeline import review_code
from jovian.logic_review.scanner import flaw_to_finding
from jovian.logic_review.schema import LogicFlaw
from jovian.threat_model.context import SourceContext

SECRET = "ghp_LOGICREVIEWSECRET0000000000000000"

FLAWS = {"flaws": [
    {"flaw_type": "broken-object-level-authorization", "title": "IDOR in GET /users/:id",
     "file": "app/routes/users.js", "line": 10, "severity": "high", "confidence": "medium",
     "evidence": "User.findById(req.params.id)", "rationale": "No ownership check on the record.",
     "fix": "Check req.user owns it.", "threat_type": "insecure-direct-object-reference"},
    {"flaw_type": "mass-assignment", "title": "Mass assignment in profile update",
     "file": "app/routes/users.js", "line": 22, "severity": "high", "confidence": "high",
     "evidence": "User.update(req.body)", "rationale": "User can set isAdmin.", "fix": "Whitelist fields."},
    {"flaw_type": "not-a-real-type", "title": "bad", "file": "app/routes/users.js", "severity": "low",
     "confidence": "low", "rationale": "x"},  # dropped: off-catalogue
    {"flaw_type": "open-redirect", "title": "redirect", "file": "does/not/exist.js", "severity": "low",
     "confidence": "low", "rationale": "x"},  # dropped: invented path
    {"flaw_type": "broken-object-level-authorization", "title": "dup", "file": "app/routes/users.js",
     "line": 10, "severity": "high", "confidence": "low", "rationale": "same as first"},  # dropped: duplicate
]}


class FakeGateway:
    """Returns queued responses in order; records the prompts it saw."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.prompts = []

    def complete(self, request, scan_id=None):
        self.prompts.append("\n".join(m["content"] for m in request.messages))
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        return AIResponse(content=json.dumps(reply), model="test-model")


def _ctx(files):
    return SourceContext(tree=list(files), files=files, skipped_secret_files=0, total_files=len(files))


# --------------------------------------------------------------------------- pipeline
def test_review_validates_dedups_and_rejects_invented_paths():
    ctx = _ctx({"app/routes/users.js": "// code", "app/app.js": "// code"})
    flaws, dropped = review_code(FakeGateway([FLAWS]), ctx)
    kinds = sorted(f.flaw_type for f in flaws)
    assert kinds == ["broken-object-level-authorization", "mass-assignment"]
    assert dropped == 2  # off-catalogue type and invented path (the duplicate is silently deduped)
    assert flaws[0].file in ctx.files


def test_review_passes_threat_hints_and_fences_code():
    ctx = _ctx({"app/routes/users.js": f"const k = '{SECRET}'"})
    gw = FakeGateway([{"flaws": []}])
    review_code(gw, ctx, threat_summaries=["insecure-direct-object-reference: IDOR in profiles"])
    prompt = gw.prompts[0]
    assert "threat model for this system flagged" in prompt and "IDOR in profiles" in prompt
    assert "<<<FILE app/routes/users.js" in prompt  # code is fenced as untrusted data


def test_empty_source_makes_no_calls():
    gw = FakeGateway([{"flaws": []}])
    flaws, dropped = review_code(gw, _ctx({}))
    assert flaws == [] and dropped == 0 and gw.prompts == []


def test_flaw_to_finding_marks_suspected():
    flaw = LogicFlaw(flaw_type="missing-function-level-authorization", title="Admin route unguarded",
                     file="app/admin.js", line=5, severity="critical", confidence="high",
                     rationale="No role check", evidence="router.get('/admin')", fix="Add requireAdmin")
    f = flaw_to_finding(flaw)
    assert f.rule_id == "logic.missing-function-level-authorization" and f.cwe == ["CWE-862"]
    assert f.extra["suspected"] is True and f.extra["confidence"] == "high"
    assert f.severity.value == "critical"


# --------------------------------------------------------------------------- scanner flow
def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


# Paths as collect() yields them after the single top folder ("app/") is unwrapped.
SCAN_FLAWS = {"flaws": [
    {"flaw_type": "broken-object-level-authorization", "title": "IDOR in GET /users/:id",
     "file": "routes/users.js", "line": 3, "severity": "high", "confidence": "medium",
     "evidence": "User.findById(req.params.id)", "rationale": "No ownership check.", "fix": "Check req.user."},
    {"flaw_type": "mass-assignment", "title": "Mass assignment in update", "file": "routes/users.js",
     "line": 4, "severity": "high", "confidence": "high", "evidence": "User.update(req.body)",
     "rationale": "User can set isAdmin.", "fix": "Whitelist fields."},
    {"flaw_type": "open-redirect", "title": "redirect", "file": "invented/path.js", "severity": "low",
     "confidence": "low", "rationale": "x"},  # dropped: invented path
]}


@pytest.fixture
def logic(monkeypatch):
    from jovian.ai import providers
    from jovian.scanners import registry

    gw = FakeGateway([SCAN_FLAWS])
    monkeypatch.setattr(registry, "logic_review_available", lambda: True)
    monkeypatch.setattr(providers, "get_gateway", lambda: gw)
    monkeypatch.setattr(get_settings(), "upload_dir", "/tmp/jovian-test-uploads")  # noqa: S108
    client, _ = register()
    project = make_project(client)
    users_js = f"// handler\nconst token = '{SECRET}';\nUser.findById(req.params.id)\nUser.update(req.body)\n"
    up = client.post(f"/api/v1/projects/{project['id']}/uploads", files={"file": ("app.zip", _zip({
        "app/routes/users.js": users_js,
        "app/app.js": "const app = require('express')();\n",
    }))}).json()
    return {"client": client, "project": project, "upload": up, "gw": gw}


def test_logic_scan_end_to_end(logic, db):
    c, pid, gw = logic["client"], logic["project"]["id"], logic["gw"]
    r = c.post(f"/api/v1/projects/{pid}/scans",
               json={"engine": "logic", "config": {"source": {"type": "upload", "upload_id": logic["upload"]["id"]}}})
    assert r.status_code == 202, r.text
    scan = c.get(f"/api/v1/scans/{r.json()['id']}").json()
    assert scan["status"] == "succeeded", scan["error"]
    assert scan["summary"]["total"] == 2  # two valid flaws; three dropped

    items = {f["rule_id"]: f for f in c.get(f"/api/v1/projects/{pid}/findings").json()["items"]}
    assert set(items) == {"logic.broken-object-level-authorization", "logic.mass-assignment"}
    assert all(f["extra"]["suspected"] is True for f in items.values())
    assert items["logic.broken-object-level-authorization"]["engine"] == "logic"
    assert not any(SECRET in p for p in gw.prompts)  # the secret in the code was redacted before the AI saw it


def test_logic_engine_listed_when_ai_available(logic):
    engines = logic["client"].get("/api/v1/engines").json()
    assert "logic" in engines
