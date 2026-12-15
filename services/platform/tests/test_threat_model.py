"""Threat modeling: schema, file selection + secret masking, AI pipeline, API flow (scripted AI)."""
import io
import json
import zipfile

import pytest
from conftest import make_project, register
from pydantic import ValidationError

from jovian.ai.gateway import AIGateway, AIResponse
from jovian.config import get_settings
from jovian.models.enums import Role, Severity
from jovian.threat_model.context import collect, redact
from jovian.threat_model.diagram import to_mermaid
from jovian.threat_model.pipeline import ThreatModelError, extract_architecture, generate_threats
from jovian.threat_model.scanner import risk_severity
from jovian.threat_model.schema import ArchitectureModel, Threat

# Built at runtime so no literal credential sits in the repo.
AWS_KEY = "AK" + "IA" + "QWERTYUIOPASDFGH"
GH_TOKEN = "gh" + "p_" + "A" * 36

MODEL = {
    "name": "Shop",
    "summary": "Online shop.",
    "components": [
        {"id": "customer", "name": "Customer", "type": "user"},
        {"id": "web", "name": "Storefront", "type": "web_app", "technology": "React"},
        {"id": "api", "name": "Shop API", "type": "api", "technology": "Express", "handles_sensitive_data": True},
        {"id": "db", "name": "Orders DB", "type": "database", "technology": "PostgreSQL"},
        {"id": "payments", "name": "Payment provider", "type": "external_service"},
    ],
    "flows": [
        {"id": "browse", "source": "customer", "target": "web", "label": "browse", "protocol": "HTTPS",
         "encrypted": True},
        {"id": "checkout", "source": "web", "target": "api", "label": "checkout", "protocol": "HTTP",
         "data": ["payment", "pii"], "authenticated": False, "encrypted": False},
        {"id": "orders", "source": "api", "target": "db", "label": "orders", "protocol": "SQL"},
        {"id": "charge", "source": "api", "target": "payments", "label": "charge card", "protocol": "HTTPS",
         "data": ["payment"], "authenticated": True, "encrypted": True},
    ],
    "boundaries": [
        {"id": "internet", "name": "Internet", "components": ["customer"]},
        {"id": "dmz", "name": "DMZ", "components": ["web", "api"]},
        {"id": "internal", "name": "Internal", "components": ["db"]},
    ],
}
THREATS = {"threats": [
    {"threat_type": "unencrypted-transit", "elements": ["checkout"], "title": "Card data sent over plain HTTP",
     "description": "An attacker on the network reads card numbers from the checkout call.",
     "likelihood": "high", "impact": "high", "mitigations": ["Use TLS between web and API"]},
    {"threat_type": "injection", "elements": ["api", "db"], "title": "SQL injection in order lookup",
     "description": "Unparameterised queries let attackers read all orders.",
     "likelihood": "medium", "impact": "high", "mitigations": ["Parameterised queries"]},
    {"threat_type": "made-up-type", "elements": ["api"], "title": "x" * 5, "description": "y" * 20,
     "likelihood": "low", "impact": "low"},
    {"threat_type": "secrets-exposure", "elements": ["ghost"], "title": "Unknown element", "description": "z" * 20,
     "likelihood": "low", "impact": "low"},
    {"threat_type": "injection", "elements": ["db", "api"], "title": "Duplicate", "description": "d" * 20,
     "likelihood": "low", "impact": "low"},
]}


class ScriptedAI:
    """Answers by pipeline step; records every prompt it receives."""

    def __init__(self, answers: dict[str, list]):
        self.answers = {k: list(v) for k, v in answers.items()}
        self.prompts: list[str] = []
        self.purposes: list[str] = []

    def complete(self, request, model):
        self.purposes.append(request.purpose)
        self.prompts.append("\n".join(m["content"] for m in request.messages))
        step = request.purpose.split(".", 1)[1]
        queue = self.answers.get(step) or [{}]
        reply = queue.pop(0) if len(queue) > 1 else queue[0]
        return AIResponse(content=json.dumps(reply), model=model)


def gateway(provider):
    return AIGateway(provider=provider, default_model="test-model")


# --------------------------------------------------------------------------- schema
def test_valid_model_and_reference_checks():
    m = ArchitectureModel.model_validate(MODEL)
    assert m.boundary_of("api") == "dmz" and "checkout" in m.element_ids()
    bad_flow = json.loads(json.dumps(MODEL))
    bad_flow["flows"][0]["target"] = "nowhere"
    dup = json.loads(json.dumps(MODEL))
    dup["components"].append({"id": "api", "name": "Again", "type": "api"})
    bad_id = json.loads(json.dumps(MODEL))
    bad_id["components"][0]["id"] = "Not Valid!"
    for broken, msg in ((bad_flow, "unknown component"), (dup, "unique"), (bad_id, "lower-case")):
        with pytest.raises(ValidationError, match=msg):
            ArchitectureModel.model_validate(broken)


def test_threat_catalogue():
    t = Threat.model_validate(THREATS["threats"][0])
    assert t.stride == "information_disclosure" and t.cwe == "CWE-319"
    with pytest.raises(ValidationError, match="unknown threat_type"):
        Threat.model_validate(THREATS["threats"][2])


@pytest.mark.parametrize("likelihood, impact, severity", [
    ("high", "high", Severity.CRITICAL), ("medium", "high", Severity.HIGH), ("high", "low", Severity.MEDIUM),
    ("low", "medium", Severity.LOW), ("low", "low", Severity.LOW),
])
def test_risk_matrix(likelihood, impact, severity):
    assert risk_severity(likelihood, impact) == severity


def test_mermaid_marks_risky_flows():
    text = to_mermaid(ArchitectureModel.model_validate(MODEL))
    assert text.startswith("flowchart LR")
    assert 'subgraph dmz["DMZ"]' in text
    assert "⚠ no auth, unencrypted" in text
    assert "linkStyle 1 stroke:#d33" in text
    assert 'db[("Orders DB' in text  # database shape


# --------------------------------------------------------------------------- file selection
def test_secret_files_never_read_and_secrets_masked(tmp_path):
    (tmp_path / "node_modules" / "lib").mkdir(parents=True)
    (tmp_path / "node_modules" / "lib" / "index.js").write_text("ignored()")
    (tmp_path / ".env").write_text(f"AWS_KEY={AWS_KEY}\n")
    (tmp_path / ".env.example").write_text("DATABASE_URL=\n")
    (tmp_path / "server.key").write_text("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n")
    (tmp_path / "package.json").write_text('{"name": "shop"}')
    (tmp_path / "Dockerfile").write_text("FROM node:22")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "config.js").write_text(
        f'const key = "{AWS_KEY}"; const gh = "{GH_TOKEN}";\npassword = "hunter2hunter2"\n'
        'const db = "postgres://admin:s3cretpass@db:5432/app";\n'
    )
    (tmp_path / "src" / "util.js").write_text("export const add = (a, b) => a + b;\n")
    ctx = collect(tmp_path)
    assert ".env" not in ctx.files and "server.key" not in ctx.files and ctx.skipped_secret_files == 2
    assert ".env.example" in ctx.files
    assert not any(p.startswith("node_modules") for p in ctx.files)
    order = list(ctx.files)
    assert order.index("package.json") < order.index("src/util.js")
    assert order.index("Dockerfile") < order.index("src/util.js")
    blob = json.dumps(ctx.files)
    for secret in (AWS_KEY, GH_TOKEN, "hunter2hunter2", "s3cretpass"):
        assert secret not in blob
    assert "[REDACTED]" in ctx.files["src/config.js"]


def test_budget_is_respected(tmp_path):
    for i in range(30):
        (tmp_path / f"f{i}.py").write_text("x = 1\n" * 2000)
    ctx = collect(tmp_path, budget_chars=20_000, per_file_chars=6_000)
    assert sum(len(t) for t in ctx.files.values()) <= 20_000


def test_redact_private_key_and_jwt():
    jwt = "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20
    text = redact(f"-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\ntoken {jwt}")
    assert "MIIabc" not in text and jwt not in text


# --------------------------------------------------------------------------- pipeline
def _ctx(tmp_path, n_files=1, size=100):
    for i in range(n_files):
        (tmp_path / f"app{i}.py").write_text("import flask\n" + "#" * size)
    return collect(tmp_path, budget_chars=10_000_000, per_file_chars=100_000)


def test_extract_single_batch_and_fencing(tmp_path):
    ai = ScriptedAI({"extract": [MODEL]})
    previous = ArchitectureModel.model_validate(MODEL)
    model = extract_architecture(gateway(ai), _ctx(tmp_path), previous=previous)
    assert model.name == "Shop" and ai.purposes == ["threat_model.extract"]
    assert "<<<FILE app0.py" in ai.prompts[0] and "UNTRUSTED DATA" in ai.prompts[0]
    assert '"id": "api"' in ai.prompts[0]  # previous ids offered for reuse


def test_invalid_model_gets_one_repair(tmp_path):
    broken = json.loads(json.dumps(MODEL))
    broken["flows"][0]["target"] = "nowhere"
    ai = ScriptedAI({"extract": [broken], "repair": [MODEL]})
    assert extract_architecture(gateway(ai), _ctx(tmp_path)).name == "Shop"
    assert ai.purposes == ["threat_model.extract", "threat_model.repair"]
    assert "unknown component" in ai.prompts[1]

    ai = ScriptedAI({"extract": [broken], "repair": [broken]})
    with pytest.raises(ThreatModelError, match="invalid architecture model twice"):
        extract_architecture(gateway(ai), _ctx(tmp_path))


def test_large_repo_is_read_in_batches_then_merged(tmp_path):
    ai = ScriptedAI({"extract": [{"partial": 1}], "merge": [MODEL]})
    model = extract_architecture(gateway(ai), _ctx(tmp_path, n_files=3, size=40_000))
    assert model.name == "Shop"
    assert ai.purposes.count("threat_model.extract") >= 2 and ai.purposes[-1] == "threat_model.merge"


def test_invalid_threats_are_dropped():
    ai = ScriptedAI({"threats": [THREATS]})
    threats, dropped = generate_threats(gateway(ai), ArchitectureModel.model_validate(MODEL))
    assert [t.threat_type for t in threats] == ["unencrypted-transit", "injection"]
    assert dropped == 3  # unknown type, unknown element, duplicate


# --------------------------------------------------------------------------- API flow
def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


@pytest.fixture
def tm(monkeypatch):
    from jovian.ai import providers
    from jovian.scanners import registry

    ai = ScriptedAI({"extract": [MODEL], "threats": [THREATS]})
    monkeypatch.setattr(registry, "threat_model_available", lambda: True)
    monkeypatch.setattr(providers, "get_gateway", lambda: gateway(ai))
    monkeypatch.setattr(get_settings(), "upload_dir", "/tmp/jovian-test-uploads")  # noqa: S108
    client, _ = register()
    project = make_project(client)
    up = client.post(f"/api/v1/projects/{project['id']}/uploads", files={"file": ("app.zip", _zip({
        "shop/package.json": '{"name": "shop", "dependencies": {"express": "4"}}',
        "shop/.env": f"AWS_KEY={AWS_KEY}\n",
        "shop/src/server.js": f'const app = require("express")(); const k = "{GH_TOKEN}";\n',
    }))}).json()
    return {"client": client, "project": project, "upload": up, "ai": ai}


def _scan(client, project_id, config):
    r = client.post(f"/api/v1/projects/{project_id}/scans", json={"engine": "threat_model", "config": config})
    assert r.status_code == 202, r.text
    return client.get(f"/api/v1/scans/{r.json()['id']}").json()


def test_threat_model_scan_view_edit_rerun(tm, db):
    c, pid, ai = tm["client"], tm["project"]["id"], tm["ai"]
    source = {"source": {"type": "upload", "upload_id": tm["upload"]["id"]}}
    scan = _scan(c, pid, source)
    assert scan["status"] == "succeeded", scan["error"]
    assert scan["summary"]["total"] == 2
    for secret in (AWS_KEY, GH_TOKEN):
        assert not any(secret in p for p in ai.prompts)  # never sent to the AI

    findings = c.get(f"/api/v1/projects/{pid}/findings").json()["items"]
    top = findings[0]
    assert top["rule_id"] == "tm.unencrypted-transit" and top["severity"] == "critical"
    assert top["extra"]["stride"] == "Information Disclosure" and top["cwe"] == ["CWE-319"]
    assert top["location"] == {"kind": "component", "name": "checkout"}

    view = c.get(f"/api/v1/projects/{pid}/threat-model").json()
    assert view["version"] == 1 and view["source"] == "ai" and "flowchart LR" in view["diagram_mermaid"]

    # Same code again: same model (cached answer) and the same threats -> nothing new.
    again = _scan(c, pid, source)
    assert again["summary"]["new"] == 0 and again["summary"]["fixed"] == 0

    # The team fixes the design: checkout now goes over authenticated TLS.
    edited = json.loads(json.dumps(MODEL))
    edited["flows"][1].update(protocol="HTTPS", authenticated=True, encrypted=True)
    r = c.put(f"/api/v1/projects/{pid}/threat-model", json={"model": edited, "note": "TLS + auth on checkout"})
    assert r.status_code == 200 and r.json()["version"] == 3 and r.json()["source"] == "user"
    ai.answers["threats"] = [{"threats": [THREATS["threats"][1]]}]
    rerun = _scan(c, pid, {"model_version": 3})  # no code needed
    assert rerun["status"] == "succeeded", rerun["error"]
    assert rerun["summary"]["fixed"] == 1  # the plain-HTTP threat is gone
    versions = c.get(f"/api/v1/projects/{pid}/threat-model/versions").json()
    assert [v["version"] for v in versions] == [3, 2, 1]


def test_edit_validation_and_permissions(tm, db):
    import uuid as _uuid

    from jovian.models import Membership

    c, pid = tm["client"], tm["project"]["id"]
    broken = json.loads(json.dumps(MODEL))
    broken["flows"][0]["source"] = "ghost"
    r = c.put(f"/api/v1/projects/{pid}/threat-model", json={"model": broken})
    assert r.status_code == 422 and "unknown component" in r.text

    viewer, vbody = register()
    org = c.get("/api/v1/auth/me").json()["memberships"][0]["organization_id"]
    db.add(Membership(user_id=_uuid.UUID(vbody["user"]["id"]), organization_id=_uuid.UUID(org), role=Role.VIEWER))
    db.commit()
    assert viewer.put(f"/api/v1/projects/{pid}/threat-model", json={"model": MODEL}).status_code == 403
    outsider, _ = register()
    assert outsider.get(f"/api/v1/projects/{pid}/threat-model").status_code == 404
    assert c.get(f"/api/v1/projects/{pid}/threat-model").status_code == 404  # none yet
    r = c.post(f"/api/v1/projects/{pid}/scans", json={"engine": "threat_model", "config": {"model_version": 9}})
    assert r.status_code == 422 and "not found" in r.text


def test_engine_requires_ai_key(monkeypatch):
    from jovian.models.enums import Engine
    from jovian.scanners.registry import available_scanners

    monkeypatch.setattr(get_settings(), "ai_api_key", None)
    assert Engine.THREAT_MODEL not in available_scanners()
    monkeypatch.setattr(get_settings(), "ai_api_key", "k")
    assert Engine.THREAT_MODEL in available_scanners()
