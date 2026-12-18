"""SAST engine: OpenGrep parsing/grouping, secret handling, AI triage, and a real end-to-end run."""
import io
import json
import shutil
import zipfile
from dataclasses import replace

import pytest
from conftest import make_project, register

from jovian.ai.gateway import AIGateway, AIResponse
from jovian.config import get_settings
from jovian.findings.fingerprint import fingerprint
from jovian.models.enums import Engine, Severity
from jovian.scanners.sast import parse_gitleaks_report, parse_opengrep_report, sast_available
from jovian.scanners.sast_triage import SYSTEM_PROMPT, build_request, parse_verdict, triage_findings

# Built at runtime so no literal token sits in the repo (GitHub push protection would flag it).
FAKE_TOKEN = "gh" + "p_" + "Zq7Lm2Xv9Rt4Kp8Wn3Yb6Hd1Fs5Gj0Ce2UaQ8"  # 36 chars after the prefix


def _result(check_id, line, *, severity="ERROR", category="security", confidence="HIGH", cwe="CWE-78: OS Command",
            lines="return subprocess.check_output(cmd, shell=True)", end=None, trace=False, path="app/views.py"):
    return {
        "check_id": check_id,
        "path": path,
        "start": {"line": line, "col": 5},
        "end": {"line": end or line, "col": 40},
        "extra": {
            "severity": severity,
            "message": f"{check_id} detected. Validate input before use.",
            "lines": lines,
            "dataflow_trace": {"x": 1} if trace else None,
            "metadata": {"category": category, "confidence": confidence, "cwe": [cwe],
                         "owasp": ["A03:2021 - Injection"], "impact": "HIGH", "likelihood": "MEDIUM"},
        },
    }


@pytest.fixture
def src(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "views.py").write_text(
        "import subprocess\n" * 6 + "    return subprocess.check_output(cmd, shell=True)\n"
    )
    return tmp_path


# --------------------------------------------------------------------------- OpenGrep parsing
def test_rules_on_same_line_and_weakness_become_one_finding(src):
    report = {"results": [
        _result("python.lang.security.subprocess-injection", 7, trace=True),
        _result("python.lang.security.audit.dangerous-subprocess-use", 7, confidence="MEDIUM"),
        _result("python.lang.security.audit.subprocess-shell-true", 7, severity="WARNING", confidence="MEDIUM"),
    ]}
    findings = parse_opengrep_report(report, src)
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "CWE-78"
    assert f.severity == Severity.HIGH
    assert f.extra["primary_rule"] == "python.lang.security.subprocess-injection"  # taint-tracked wins
    prefixed = {"results": [_result("opt.sast-rules.python.x.rule", 7)]}
    assert parse_opengrep_report(prefixed, src)[0].extra["primary_rule"] == "python.x.rule"
    assert len(f.extra["rules"]) == 3
    assert f.location == {"kind": "file", "path": "app/views.py", "line_start": 7, "line_end": 7, "column": 5}


def test_non_security_and_low_confidence_noise_dropped(src):
    report = {"results": [
        _result("python.best-practice.x", 7, category="best-practice"),
        _result("python.audit.y", 7, severity="WARNING", confidence="LOW", cwe="CWE-89: SQL"),
    ]}
    assert parse_opengrep_report(report, src) == []
    assert len(parse_opengrep_report(report, src, include_low_confidence=True)) == 1


def test_low_confidence_error_is_kept(src):
    # Upstream tags pickle.loads(request.data) as LOW confidence; it is still a real ERROR.
    report = {"results": [_result("python.flask.insecure-deserialization", 7, confidence="LOW", cwe="CWE-502: D")]}
    assert parse_opengrep_report(report, src)[0].rule_id == "CWE-502"


def test_high_impact_high_likelihood_high_confidence_is_critical(src):
    r = _result("x", 7)
    r["extra"]["metadata"]["likelihood"] = "HIGH"
    assert parse_opengrep_report({"results": [r]}, src)[0].severity == Severity.CRITICAL


def test_identity_stable_when_code_moves_or_rule_changes(src):
    first = parse_opengrep_report({"results": [_result("rule.a", 7, lines="check_output(cmd, shell=True)")]}, src)[0]
    # Same line, but a different rule wins with a different matched span.
    other = parse_opengrep_report({"results": [_result("rule.b", 7, lines="subprocess.check_output(cmd")]}, src)[0]
    assert fingerprint(Engine.SAST, first) == fingerprint(Engine.SAST, other)
    # Code moved down 3 lines: same issue.
    content = (src / "app" / "views.py").read_text()
    (src / "app" / "views.py").write_text("\n\n\n" + content)
    moved = parse_opengrep_report({"results": [_result("rule.a", 10)]}, src)[0]
    assert fingerprint(Engine.SAST, moved) == fingerprint(Engine.SAST, first)


def test_one_finding_per_line_with_majority_cwe(src):
    report = {"results": [
        _result("sql-a", 7, severity="WARNING", cwe="CWE-89: SQL"),
        _result("sql-b", 7, severity="WARNING", cwe="CWE-89: SQL"),
        _result("tainted-sql-string", 7, cwe="CWE-704: Incorrect Type Conversion", trace=True),
    ]}
    findings = parse_opengrep_report(report, src)
    assert len(findings) == 1
    assert findings[0].rule_id == "CWE-89"  # most rules agree, even though the strongest rule says CWE-704
    assert findings[0].extra["primary_rule"] == "tainted-sql-string"
    assert {c.split(":")[0] for c in findings[0].cwe} == {"CWE-89", "CWE-704"}


# --------------------------------------------------------------------------- secrets
def test_secret_value_never_stored(tmp_path):
    entries = [{"RuleID": "github-pat", "Description": "GitHub Personal Access Token", "File": str(tmp_path / "cfg.py"),
                "StartLine": 3, "EndLine": 3, "StartColumn": 9, "Secret": FAKE_TOKEN,
                "Match": f'TOKEN = "{FAKE_TOKEN}"', "Entropy": 4.8, "Tags": []}]
    f = parse_gitleaks_report(entries, tmp_path)[0]
    stored = json.dumps({"t": f.title, "e": f.evidence, "s": f.snippet, "x": f.extra, "d": f.description,
                         "r": f.remediation, "l": f.location})
    assert FAKE_TOKEN not in stored
    assert FAKE_TOKEN[:4] in f.evidence and "[redacted]" in f.evidence
    assert f.rule_id == "secret.github-pat" and f.location["path"] == "cfg.py"
    assert f.snippet.startswith("secret-sha256:")

    # The same token also matched by the generic rule (different captured text) -> still one finding.
    generic = {**entries[0], "RuleID": "generic-api-key", "Secret": f'"{FAKE_TOKEN}"'}
    assert [x.rule_id for x in parse_gitleaks_report([generic, entries[0]], tmp_path)] == ["secret.github-pat"]

    moved = parse_gitleaks_report([{**entries[0], "StartLine": 40, "EndLine": 40}], tmp_path)[0]
    assert fingerprint(Engine.SAST, moved) == fingerprint(Engine.SAST, f)  # same secret = same finding
    other = parse_gitleaks_report([{**entries[0], "Secret": FAKE_TOKEN[:-1] + "X"}], tmp_path)[0]
    assert fingerprint(Engine.SAST, other) != fingerprint(Engine.SAST, f)


# --------------------------------------------------------------------------- AI triage
class ScriptedProvider:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def complete(self, request, model):
        self.requests.append(request)
        return AIResponse(content=self.replies.pop(0) if self.replies else "{}", model=model)


def _verdict(v="true_positive", c=0.9):
    return json.dumps({"verdict": v, "confidence": c, "explanation": "Attacker controls cmd.", "fix": "use a list"})


def test_triage_attaches_verdicts(src):
    findings = parse_opengrep_report({"results": [_result("a", 7)]}, src)
    provider = ScriptedProvider([_verdict()])
    stats = triage_findings(findings, src, gateway=AIGateway(provider=provider, default_model="m"))
    assert stats["reviewed"] == 1 and stats["true_positive"] == 1
    assert findings[0].extra["ai_triage"]["verdict"] == "true_positive"
    assert findings[0].extra["ai_triage"]["prompt_version"] == "sast-triage-v1"


def test_triage_untrusted_code_is_fenced_in_user_message(src):
    f = parse_opengrep_report({"results": [_result("a", 7)]}, src)[0]
    req = build_request(src, f)
    assert req.messages[0] == {"role": "system", "content": SYSTEM_PROMPT}
    assert "UNTRUSTED DATA" in SYSTEM_PROMPT
    user = req.messages[1]["content"]
    assert "<<<CODE" in user and "CODE>>>" in user
    assert ">>    7 |" in user  # flagged line marked
    assert req.json_output and req.temperature == 0.0


@pytest.mark.parametrize(
    "reply", ["not json", '{"verdict": "definitely"}', '{"verdict": "true_positive", "confidence": "x"}']
)
def test_off_schema_replies_discarded(reply):
    assert parse_verdict(reply) is None


def test_confidence_clamped():
    assert parse_verdict('{"verdict": "false_positive", "confidence": 7}')["confidence"] == 1.0


def test_triage_skipped_without_ai_key(src, monkeypatch):
    monkeypatch.setattr(get_settings(), "ai_api_key", None)
    findings = parse_opengrep_report({"results": [_result("a", 7)]}, src)
    assert triage_findings(findings, src)["status"] == "skipped"
    assert "ai_triage" not in findings[0].extra


def test_triage_limit_most_severe_first(src, monkeypatch):
    monkeypatch.setattr(get_settings(), "sast_ai_max_findings", 1)
    base = parse_opengrep_report({"results": [_result("a", 7, severity="WARNING")]}, src)[0]
    critical = replace(base, severity=Severity.CRITICAL, rule_id="CWE-94", extra={})
    provider = ScriptedProvider([_verdict()])
    stats = triage_findings([base, critical], src, gateway=AIGateway(provider=provider, default_model="m"))
    assert stats["reviewed"] == 1 and stats["skipped_over_limit"] == 1
    assert "ai_triage" in critical.extra and "ai_triage" not in base.extra


# --------------------------------------------------------------------------- real end-to-end
VULN_APP = {
    "app/views.py": (
        "import subprocess, pickle, sqlite3\n"
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n\n"
        "@app.route('/run')\n"
        "def run():\n"
        "    return subprocess.check_output(request.args.get('cmd'), shell=True)\n\n"
        "@app.route('/load', methods=['POST'])\n"
        "def load():\n"
        "    return pickle.loads(request.data)\n\n"
        "@app.route('/user')\n"
        "def user():\n"
        "    db = sqlite3.connect('x.db')\n"
        "    return str(db.execute(\"SELECT * FROM users WHERE name = '%s'\" % request.args['name']).fetchall())\n"
    ),
    "app/settings.py": f'GITHUB_TOKEN = "{FAKE_TOKEN}"\n',
    "node_modules/lib/index.js": "eval(location.hash)\n",  # vendored: must be ignored
}


@pytest.mark.skipif(not sast_available(), reason="SAST tools not installed (run inside the platform image)")
def test_real_sast_scan_end_to_end(monkeypatch):
    monkeypatch.setattr(get_settings(), "upload_dir", "/tmp/jovian-test-uploads")  # noqa: S108
    monkeypatch.setattr(get_settings(), "ai_api_key", None)
    shutil.rmtree("/tmp/jovian-test-uploads", ignore_errors=True)  # noqa: S108
    client, _ = register()
    project = make_project(client)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in VULN_APP.items():
            zf.writestr(name, text)
    up = client.post(
        f"/api/v1/projects/{project['id']}/uploads", files={"file": ("app.zip", buf.getvalue())}
    ).json()
    r = client.post(f"/api/v1/projects/{project['id']}/scans",
                    json={"engine": "sast", "config": {"source": {"type": "upload", "upload_id": up["id"]}}})
    scan = client.get(f"/api/v1/scans/{r.json()['id']}").json()
    assert scan["status"] == "succeeded", scan["error"]

    items = client.get(f"/api/v1/projects/{project['id']}/findings?size=200").json()["items"]
    by_weakness = {f["rule_id"] for f in items}
    assert "CWE-78" in by_weakness  # command injection
    assert "CWE-502" in by_weakness  # insecure deserialization (LOW-confidence ERROR rule)
    assert "CWE-89" in by_weakness  # SQL injection, despite mixed upstream CWE tags
    assert "secret.github-pat" in by_weakness
    lines = [(f["location"]["path"], f["location"]["line_start"]) for f in items if f["engine"] == "sast"]
    dup = [(f["rule_id"], f["location"], f["extra"].get("primary_rule")) for f in items if f["engine"] == "sast"]
    assert len(lines) == len(set(lines)), dup  # never two findings for one line
    assert not any("node_modules" in f["location"]["path"] for f in items)
    assert FAKE_TOKEN not in json.dumps(items)
    # One finding per weakness per line, even though several rules match the subprocess call.
    cmd = [f for f in items if f["rule_id"] == "CWE-78"]
    assert len(cmd) == 1 and len(cmd[0]["extra"]["rules"]) >= 2


# --------------------------------------------------------------------------- own rules and credentials
def test_hardcoded_credential_findings_never_keep_the_value(src, monkeypatch):
    config = 'module.exports = {\n  cookieSecret: "session_cookie_secret_key_here",\n};\n'
    (src / "app" / "config.js").write_text(config)
    report = {"results": [_result("app.jovian.scanners.rules.javascript.jovian.js.hardcoded-config-secret", 2,
                                  cwe="CWE-798: Use of Hard-coded Credentials", path="app/config.js",
                                  lines='  cookieSecret: "session_cookie_secret_key_here",')]}
    from jovian.config import get_settings

    monkeypatch.setattr(get_settings(), "sast_own_rules_dir", "/app/jovian/scanners/rules")
    [f] = parse_opengrep_report(report, src)
    assert "session_cookie_secret_key_here" not in (f.evidence or "")
    assert "sess…[redacted]" in f.evidence
    assert f.snippet.startswith("sha256:")  # stable identity without the secret
    assert f.extra["primary_rule"] == "jovian.js.hardcoded-config-secret"  # own-rule id cleaned

    from jovian.scanners.sast_triage import reviewable

    assert not reviewable(f)  # never sent to the AI


def test_own_rules_pass_their_opengrep_tests():
    """Each rule in jovian/scanners/rules has a test file marking lines that must and must not match."""
    import shutil
    import subprocess  # noqa: S404
    from pathlib import Path

    from jovian.config import get_settings

    if not shutil.which(get_settings().opengrep_path):
        pytest.skip("opengrep not installed here (the platform image and the benchmark CI job have it)")
    rules = Path(__file__).resolve().parents[1] / "jovian" / "scanners" / "rules"
    cmd = [get_settings().opengrep_path, "test", str(rules)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)  # noqa: S603 — fixed command
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    assert "All tests passed" in proc.stdout + proc.stderr


def test_low_confidence_rules_proven_precise_are_kept(src):
    keep = _result("java.lang.security.audit.crypto.weak-random", 7, severity="WARNING", confidence="LOW",
                   cwe="CWE-330: Use of Insufficiently Random Values")
    drop = _result("java.lang.security.audit.sqli.jdbc-sqli", 7, severity="WARNING", confidence="LOW",
                   cwe="CWE-89: SQL Injection")
    rules = {r for f in parse_opengrep_report({"results": [keep, drop]}, src) for r in f.extra["rules"]}
    assert rules == {"java.lang.security.audit.crypto.weak-random"}

