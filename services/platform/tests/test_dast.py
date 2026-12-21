"""DAST: ownership verification, target rules, ZAP/nuclei parsing, scan safety. No real site is contacted."""
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from conftest import make_project, org_id_of, register
from sqlalchemy import select

from jovian.config import get_settings
from jovian.dast import scanner as dast_scanner
from jovian.dast import targets
from jovian.dast.scanner import DastScanner, parse_nuclei_results, parse_zap_alerts
from jovian.dast.targets import TargetError, check_target, normalize_domain
from jovian.models import AuditEvent, Membership, Scan, User, VerifiedDomain
from jovian.models.enums import Role, Severity
from jovian.scans import events
from jovian.scans.runner import execute_scan
from jovian.scans.secrets import _key as secret_key


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    """Treat test domains as public without real DNS; private/loopback names stay refused."""
    from jovian.sources import SourceError

    def fake_public(host):
        if host in ("localhost", "postgres", "internal.corp"):
            raise SourceError(f"Host '{host}' resolves to a non-public address; refusing to clone")

    monkeypatch.setattr(targets, "_assert_public_host", fake_public)


def _verified(db, org_id, domain, method="dns", age_days=1):
    d = VerifiedDomain(organization_id=uuid.UUID(str(org_id)), domain=domain, token="t", method=method,
                       verified_at=datetime.now(UTC) - timedelta(days=age_days))
    db.add(d)
    db.commit()
    return d


# --------------------------------------------------------------------------- domains & targets
@pytest.mark.parametrize("raw, expected", [("App.Example.COM.", "app.example.com"), ("bücher.de", "xn--bcher-kva.de")])
def test_normalize_domain(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["https://example.com", "example.com/x", "example.com:8443", "*.example.com",
                                 "10.0.0.1", "localhost", "a..b"])
def test_normalize_domain_rejects(raw):
    with pytest.raises(TargetError):
        normalize_domain(raw)


def test_target_rules(db):
    client, _ = register()
    org = org_id_of(client)
    _verified(db, org, "example.com", method="dns")
    _verified(db, org, "shop.example.org", method="http")
    _verified(db, org, "old.example.net", method="dns", age_days=400)
    oid = uuid.UUID(org)

    assert check_target(db, oid, "https://example.com/app?x=1").url == "https://example.com/app?x=1"
    assert check_target(db, oid, "https://api.example.com/").host == "api.example.com"  # DNS covers subdomains
    assert check_target(db, oid, "https://shop.example.org:8443/").origin == "https://shop.example.org:8443"
    for bad, msg in [
        ("https://sub.shop.example.org/", "not a verified"),  # HTTP-file proof covers only the exact host
        ("https://old.example.net/", "not a verified"),  # expired
        ("https://evil.com/", "not a verified"),
        ("https://93.184.216.34/", "IP address"),
        ("ftp://example.com/", "http"),
        ("https://user:pw@example.com/", "credentials"),
        ("https://localhost/", "non-public"),
    ]:
        with pytest.raises(TargetError, match=msg):
            check_target(db, oid, bad)


def test_other_orgs_domains_dont_count(db):
    alice, _ = register()
    bob, _ = register()
    _verified(db, org_id_of(alice), "alice.example.com")
    with pytest.raises(TargetError):
        check_target(db, uuid.UUID(org_id_of(bob)), "https://alice.example.com/")


def test_lab_hosts_skip_verification(db, monkeypatch):
    client, _ = register()
    monkeypatch.setattr(get_settings(), "dast_lab_hosts", "juice-shop")
    t = check_target(db, uuid.UUID(org_id_of(client)), "http://juice-shop:3000/")
    assert t.lab is True


def test_domain_api_flow(db, monkeypatch):
    admin, body = register()
    org = org_id_of(admin)
    r = admin.post(f"/api/v1/organizations/{org}/domains", json={"domain": "Example.com"})
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["domain"] == "example.com" and d["verified"] is False
    token = d["instructions"]["dns"]["value"]
    assert d["instructions"]["dns"]["name"] == "_jovian-challenge.example.com"
    assert admin.post(f"/api/v1/organizations/{org}/domains", json={"domain": "example.com"}).status_code == 409

    monkeypatch.setattr(targets, "check_dns", lambda domain, tok: False)
    monkeypatch.setattr(targets, "check_http", lambda domain, tok: False)
    r = admin.post(f"/api/v1/domains/{d['id']}/verify", json={})
    assert r.status_code == 422 and "Token not found" in r.text

    monkeypatch.setattr(targets, "check_dns", lambda domain, tok: tok == token)
    r = admin.post(f"/api/v1/domains/{d['id']}/verify", json={})
    assert r.status_code == 200 and r.json()["verified"] is True and r.json()["method"] == "dns"

    # A viewer sees the domain but not the token; members can't add domains; outsiders see nothing.
    viewer, vbody = register()
    member, mbody = register()
    for b, role in ((vbody, Role.VIEWER), (mbody, Role.MEMBER)):
        db.add(Membership(user_id=uuid.UUID(b["user"]["id"]), organization_id=uuid.UUID(org), role=role))
    db.commit()
    listed = viewer.get(f"/api/v1/organizations/{org}/domains").json()
    assert listed[0]["verified"] is True and listed[0]["instructions"] is None
    assert member.post(f"/api/v1/organizations/{org}/domains", json={"domain": "x.example.com"}).status_code == 403
    outsider, _ = register()
    assert outsider.get(f"/api/v1/organizations/{org}/domains").status_code == 404
    assert outsider.post(f"/api/v1/domains/{d['id']}/verify", json={}).status_code == 404

    assert admin.delete(f"/api/v1/domains/{d['id']}").status_code == 204
    assert db.scalar(select(AuditEvent).where(AuditEvent.action == "domain.verify")) is not None


# --------------------------------------------------------------------------- parsing
ZAP_ALERTS = [
    *[{"pluginId": "10038", "alert": "Content Security Policy (CSP) Header Not Set", "risk": "Medium",
       "confidence": "High", "cweid": "693", "url": f"https://example.com/page{i}", "method": "GET", "param": "",
       "solution": "Set a CSP header.", "tags": {"OWASP_2021_A05": "x"}} for i in range(30)],
    {"pluginId": "40012", "alert": "Cross Site Scripting (Reflected)", "risk": "High", "confidence": "Medium",
     "cweid": "79", "url": "https://example.com/search?q=abc", "method": "GET", "param": "q", "messageId": "7",
     "attack": "<script>alert(1)</script>", "evidence": "<script>alert(1)</script>",
     "tags": {"OWASP_2021_A03": "x"}},
    {"pluginId": "40012", "alert": "Cross Site Scripting (Reflected)", "risk": "High", "confidence": "Medium",
     "cweid": "79", "url": "https://example.com/search?q=other", "method": "GET", "param": "q"},
    {"pluginId": "10021", "alert": "X-Content-Type-Options Header Missing", "risk": "Low",
     "confidence": "False Positive", "url": "https://example.com/", "param": ""},
    *[{"pluginId": "3", "alert": "Session ID in URL Rewrite", "risk": "Medium", "confidence": "High",
       "url": f"https://example.com/socket?sid={i}", "param": "sid"} for i in range(5)],
    {"pluginId": "10109", "alert": "Modern Web Application", "risk": "Informational", "confidence": "Medium",
     "url": "https://example.com/", "param": ""},
]


def test_exchange_redacts_credentials_keeps_payload():
    from jovian.dast.exchange import build_exchange, redact_text

    message = {
        "requestHeader": "POST /login HTTP/1.1\nHost: app\nAuthorization: Bearer tok123\n"
                         "Cookie: sid=abc\nX-Api-Key: key123\nContent-Type: application/json",
        "requestBody": "' OR '1'='1",
        "responseHeader": "HTTP/1.1 500 Error\nSet-Cookie: sid=newsecret; HttpOnly",
        "responseBody": "SQL syntax error near ''1'='1'",
    }
    proof = build_exchange(message, auth_header_names={"X-Custom-Auth"})
    req = proof["request"]["headers"]
    assert "Bearer tok123" not in req and "sid=abc" not in req and "key123" not in req
    assert req.count("[redacted]") == 3  # Authorization, Cookie, X-Api-Key
    assert "Content-Type: application/json" in req  # ordinary headers kept
    assert proof["request"]["body"] == "' OR '1'='1"  # the attack payload is shown
    assert "SQL syntax error" in proof["response"]["body"]  # and the proof it worked
    assert "newsecret" not in proof["response"]["headers"]  # Set-Cookie redacted
    cleaned = redact_text("Authorization: Bearer leak")
    assert "leak" not in cleaned and "[redacted]" in cleaned


def test_zap_site_wide_issues_grouped_and_page_issues_kept():
    findings = {f.rule_id: f for f in parse_zap_alerts(ZAP_ALERTS)}
    assert set(findings) == {"zap.10038", "zap.40012", "zap.3"}  # false positive + informational dropped
    sid = findings["zap.3"]  # passive rule with a parameter: still one site-wide finding
    assert sid.extra["scope"] == "site" and sid.extra["instance_count"] == 5
    assert sid.location == {"kind": "url", "method": "GET", "url": "https://example.com/", "parameter": "sid"}
    csp = findings["zap.10038"]
    assert csp.extra["scope"] == "site" and csp.extra["instance_count"] == 30 and len(csp.extra["instances"]) == 20
    assert csp.location == {"kind": "url", "method": "GET", "url": "https://example.com/", "parameter": None}
    assert csp.owasp == ["A05:2021"] and csp.cwe == ["CWE-693"]
    xss = findings["zap.40012"]
    assert xss.severity == Severity.HIGH
    assert xss.location == {"kind": "url", "method": "GET", "url": "https://example.com/search", "parameter": "q"}
    assert xss.extra["instance_count"] == 2
    assert len(parse_zap_alerts(ZAP_ALERTS, include_informational=True)) == 4


NUCLEI_LINES = [
    json.dumps({"template-id": "nginx-version", "matcher-name": "nginx",
                "info": {"name": "Nginx Version Detect", "severity": "info", "tags": ["tech", "nginx"]},
                "matched-at": "https://example.com/"}),
    json.dumps({"template-id": "git-config", "info": {"name": "Git Config Exposure", "severity": "medium",
                "tags": "exposure,config,git", "classification": {"cwe-id": ["cwe-200"]}},
                "matched-at": "https://example.com/.git/config", "extracted-results": ["[core]"],
                "request": "GET /.git/config\nAuthorization: Bearer SECRET-HDR", "curl-command": "curl -H SECRET-HDR"}),
    json.dumps({"template-id": "git-config", "info": {"name": "Git Config Exposure", "severity": "medium"},
                "matched-at": "https://example.com/.git/config"}),
    json.dumps({"template-id": "CVE-2021-41773", "info": {"name": "Apache Path Traversal", "severity": "critical",
                "classification": {"cve-id": ["cve-2021-41773"], "cvss-score": 7.5}},
                "matched-at": "https://example.com/cgi-bin/.%2e/.%2e/etc/passwd"}),
    json.dumps({"template-id": "robots-txt", "info": {"name": "robots.txt", "severity": "info", "tags": ["misc"]},
                "matched-at": "https://example.com/robots.txt"}),
    "not json at all",
]


def test_nuclei_parsing():
    findings, tech = parse_nuclei_results(NUCLEI_LINES)
    assert tech == ["Nginx Version Detect (nginx)"]
    by_rule = {f.rule_id: f for f in findings}
    assert set(by_rule) == {"nuclei.git-config", "CVE-2021-41773"}  # duplicate + info dropped
    assert by_rule["CVE-2021-41773"].severity == Severity.CRITICAL and by_rule["CVE-2021-41773"].cvss == 7.5
    assert by_rule["nuclei.git-config"].evidence == "[core]"
    assert "SECRET-HDR" not in json.dumps([f.__dict__ for f in findings], default=str)


def test_nuclei_command_is_safe(monkeypatch, tmp_path):
    captured = {}

    def fake_run(cmd, ctx, **kw):
        captured["cmd"] = cmd
        (ctx.workspace / "nuclei.jsonl").write_text("\n".join(NUCLEI_LINES))

    monkeypatch.setattr(dast_scanner, "run_tool", fake_run)

    class Ctx:
        workspace = tmp_path

    for mode in ("passive", "active"):
        DastScanner()._nuclei("https://example.com/", mode, {"Authorization": "Bearer x"}, False, 60, Ctx())
        cmd = " ".join(captured["cmd"])
        assert "-ni" in captured["cmd"] and "-duc" in captured["cmd"] and "-omit-raw" in captured["cmd"]
        excluded = captured["cmd"][captured["cmd"].index("-etags") + 1].split(",")
        assert {"dos", "fuzz", "bruteforce", "default-login"} <= set(excluded)
        if mode == "passive":
            assert {"rce", "sqli", "intrusive", "cve"} <= set(excluded)
            assert captured["cmd"][captured["cmd"].index("-tags") + 1] == "misconfig,exposure,tech,takeover"
        else:
            assert "-tags" not in captured["cmd"]
        assert "Authorization: Bearer x" in cmd
    assert not (tmp_path / "nuclei.jsonl").exists()  # raw results removed after parsing


# --------------------------------------------------------------------------- scans
class FakeZap:
    instances: list["FakeZap"] = []

    def __init__(self, *a, **k):
        self.headers, self.calls = {}, []
        FakeZap.instances.append(self)

    def __getattr__(self, name):  # any call not defined below is recorded and succeeds
        def method(*a, **k):
            self.calls.append(name)
        return method

    def version(self):
        return "2.17.1"

    def new_context(self, *a):
        self.calls.append("new_context")
        return "1"

    def add_request_header(self, name, value):
        self.headers[name] = value

    def remove_request_header(self, name):
        self.headers.pop(name, None)

    def spider(self, *a):
        return "1"

    def spider_progress(self, scan_id):
        return 100

    def ajax_spider_running(self):
        return False

    def passive_queue(self):
        return 0

    def active_scan(self, *a, **k):
        self.calls.append("active_scan")
        return "2"

    def active_progress(self, scan_id):
        return 100

    def import_openapi(self, url, target, context_id):
        self.calls.append("import_openapi")
        return []

    def import_graphql(self, endpoint):
        self.calls.append("import_graphql")

    def message(self, message_id):
        self.calls.append("message")
        return {
            "requestHeader": "GET /search?q=<script>alert(1)</script> HTTP/1.1\nHost: example.com\n"
                             "Authorization: Bearer HDR-SECRET-1\nCookie: session=SECRET",
            "requestBody": "",
            "responseHeader": "HTTP/1.1 200 OK\nSet-Cookie: session=SECRET",
            "responseBody": "<html><script>alert(1)</script></html>",
        }

    def urls(self, base):
        return [base + "/", base + "/search"]

    def alerts(self, base):
        import copy

        return copy.deepcopy(ZAP_ALERTS)


@pytest.fixture
def dast(monkeypatch, db):
    from jovian.scanners import registry

    FakeZap.instances = []
    monkeypatch.setattr(registry, "dast_available", lambda: True)
    monkeypatch.setattr(dast_scanner, "ZapClient", FakeZap)
    monkeypatch.setattr(DastScanner, "_nuclei", lambda self, *a: parse_nuclei_results(NUCLEI_LINES))
    monkeypatch.setattr(get_settings(), "enable_intel", False)
    client, body = register()
    project = make_project(client)
    client.patch(f"/api/v1/projects/{project['id']}", json={"target_url": "https://app.example.com/"})
    return {"client": client, "project": project, "org": org_id_of(client), "user": body["user"]}


def test_unverified_target_is_refused(dast):
    r = dast["client"].post(f"/api/v1/projects/{dast['project']['id']}/scans", json={"engine": "dast"})
    assert r.status_code == 422 and "not a verified domain" in r.text


def test_passive_scan_end_to_end(dast, db):
    _verified(db, dast["org"], "example.com")
    c, pid = dast["client"], dast["project"]["id"]
    r = c.post(f"/api/v1/projects/{pid}/scans",
               json={"engine": "dast", "config": {"exclude_paths": ["/logout.*"]},
                     "auth_headers": {"Authorization": "Bearer HDR-SECRET-1"}})
    assert r.status_code == 202, r.text
    scan = c.get(f"/api/v1/scans/{r.json()['id']}").json()
    assert scan["status"] == "succeeded", scan["error"]
    assert scan["config"]["mode"] == "passive" and scan["config"]["target"] == "https://app.example.com/"
    zap = FakeZap.instances[-1]
    assert "active_scan" not in zap.calls  # passive mode never attacks
    assert zap.headers == {}  # auth header rules removed after the scan
    assert "new_session" in zap.calls  # ZAP data wiped afterwards

    items = c.get(f"/api/v1/projects/{pid}/findings?size=50").json()["items"]
    assert {f["rule_id"] for f in items} == {"zap.10038", "zap.40012", "zap.3", "nuclei.git-config", "CVE-2021-41773"}
    row = db.get(Scan, uuid.UUID(scan["id"]))
    assert row.artifacts["technologies"] == ["Nginx Version Detect (nginx)"]
    blob = json.dumps({"config": row.config, "artifacts": row.artifacts, "findings": items})
    assert "HDR-SECRET-1" not in blob
    audit = db.scalar(select(AuditEvent).where(AuditEvent.action == "scan.start"))
    assert audit.data["auth_headers"] == ["Authorization"] and "HDR-SECRET-1" not in json.dumps(audit.data)
    assert events.client().exists(secret_key(scan["id"], "auth_headers")) == 0


def test_active_mode_needs_admin(dast, db):
    _verified(db, dast["org"], "example.com")
    member, mbody = register()
    db.add(Membership(user_id=uuid.UUID(mbody["user"]["id"]), organization_id=uuid.UUID(dast["org"]),
                      role=Role.MEMBER))
    db.commit()
    pid = dast["project"]["id"]
    body = {"engine": "dast", "config": {"mode": "active"}}
    assert member.post(f"/api/v1/projects/{pid}/scans", json=body).status_code == 403
    assert member.post(f"/api/v1/projects/{pid}/scans", json={"engine": "dast"}).status_code == 202  # passive ok
    r = dast["client"].post(f"/api/v1/projects/{pid}/scans", json=body)  # owner
    assert r.status_code == 202
    assert "active_scan" in FakeZap.instances[-1].calls


def test_active_scan_attaches_the_redacted_exchange(dast, db):
    _verified(db, dast["org"], "example.com")
    c, pid = dast["client"], dast["project"]["id"]
    r = c.post(f"/api/v1/projects/{pid}/scans", json={"engine": "dast", "config": {"mode": "active"}})
    assert r.status_code == 202, r.text
    assert db.get(Scan, uuid.UUID(r.json()["id"])).artifacts["exchanges_captured"] == 1
    items = {f["rule_id"]: f for f in c.get(f"/api/v1/projects/{pid}/findings?size=50").json()["items"]}
    exchange = items["zap.40012"]["extra"]["exchange"]
    assert "GET /search?q=" in exchange["request"]["headers"] and "[redacted]" in exchange["request"]["headers"]
    assert "<html>" in exchange["response"]["body"]
    assert "exchange" not in items["zap.10038"]["extra"]
    # It is the scanner's own evidence: nothing was re-tested, so nothing may claim to be proved.
    assert not any("proved" in f["extra"] for f in items.values())
    blob = json.dumps(items)
    assert "HDR-SECRET-1" not in blob and "session=SECRET" not in blob


def test_active_rules_are_told_apart_from_passive_ones():
    from jovian.dast.scanner import is_active_rule

    assert all(is_active_rule(n) for n in (6, 7, 20019, 40012, 40018, "90020"))  # path traversal, redirect...
    assert not any(is_active_rule(n) for n in (3, 10038, 10021, 90001, 90022, 90033, "", "x"))


def test_passive_scan_does_not_close_what_only_an_active_scan_can_see(dast, db):
    _verified(db, dast["org"], "example.com")
    c, pid = dast["client"], dast["project"]["id"]

    def scan(mode, alerts):
        FakeZap.alerts = lambda self, base: [
            {**a, "url": a["url"].replace("https://example.com", "https://app.example.com")} for a in alerts]
        r = c.post(f"/api/v1/projects/{pid}/scans", json={"engine": "dast", "config": {"mode": mode}})
        assert r.status_code == 202, r.text
        items = c.get(f"/api/v1/projects/{pid}/findings?size=50").json()["items"]
        return {f["rule_id"]: f["status"] for f in items}

    original = FakeZap.alerts
    try:
        assert scan("active", ZAP_ALERTS)["zap.40012"] == "open"
        after_passive = scan("passive", [])
        assert after_passive["zap.40012"] == "open"  # a passive scan never tests for it
        assert after_passive["zap.10038"] == "fixed"  # but it does check headers
        assert scan("active", [])["zap.40012"] == "fixed"
    finally:
        FakeZap.alerts = original


def test_login_check_reports_whether_the_session_is_valid(dast, db, monkeypatch):
    _verified(db, dast["org"], "example.com")
    c, pid = dast["client"], dast["project"]["id"]

    def scan_with(page_body):
        monkeypatch.setattr(dast_scanner, "_fetch_body", lambda url, headers, **k: page_body)
        r = c.post(f"/api/v1/projects/{pid}/scans", json={
            "engine": "dast", "config": {"logged_in_regex": "Sign out"},
            "auth_headers": {"Authorization": "Bearer X"}})
        assert r.status_code == 202, r.text
        return db.get(Scan, uuid.UUID(r.json()["id"])).artifacts

    db.expire_all()
    assert scan_with("<a href='/logout'>Sign out</a>")["authenticated_session_verified"] is True
    db.expire_all()
    assert scan_with("<form>Please sign in</form>")["authenticated_session_verified"] is False
    latest = c.get(f"/api/v1/projects/{pid}/scans").json()["items"][0]
    assert any("NOT logged in" in w for w in latest["summary"]["warnings"])  # the user is told, not just the log


def test_login_check_never_sends_the_header_to_another_site():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    seen = {}

    def server(name, location=None):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                seen[name] = self.headers.get("Authorization")
                self.send_response(302 if location else 200)
                if location:
                    self.send_header("Location", location)
                self.end_headers()
                self.wfile.write(b"hello")

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv

    other = server("other")
    app = server("app", f"http://127.0.0.1:{other.server_port}/")
    try:
        assert dast_scanner._fetch_body(f"http://127.0.0.1:{app.server_port}/", {"Authorization": "Bearer X"}) is None
    finally:
        app.shutdown()
        other.shutdown()
    assert seen == {"app": "Bearer X"}  # the redirect to the other origin was not followed


def test_openapi_definition_is_imported(dast, db):
    _verified(db, dast["org"], "example.com")
    c, pid = dast["client"], dast["project"]["id"]
    r = c.post(f"/api/v1/projects/{pid}/scans", json={
        "engine": "dast", "config": {"mode": "active",
                                     "openapi_url": "https://app.example.com/api-docs/swagger.json"}})
    assert r.status_code == 202, r.text
    scan = c.get(f"/api/v1/scans/{r.json()['id']}").json()
    assert scan["config"]["openapi_url"] == "https://app.example.com/api-docs/swagger.json"
    assert "import_openapi" in FakeZap.instances[-1].calls
    assert db.get(Scan, uuid.UUID(scan["id"])).artifacts["openapi_import"]["errors"] == []


@pytest.mark.parametrize("key", ["openapi_url", "graphql_url"])
def test_importing_an_api_definition_needs_active_mode(dast, db, key):
    """ZAP calls every operation while importing, DELETE included: never in a scan sold as safe for production."""
    _verified(db, dast["org"], "example.com")
    c, pid = dast["client"], dast["project"]["id"]
    r = c.post(f"/api/v1/projects/{pid}/scans", json={
        "engine": "dast", "config": {"mode": "passive", key: "https://app.example.com/api"}})
    assert r.status_code == 422 and "active mode" in r.text
    # Second line of defence, for a config that got past the API.
    zap = FakeZap()
    DastScanner()._import_api_defs(zap, "o", "1", {"mode": "passive", key: "https://app.example.com/api"}, None, {})
    assert zap.calls == []


def test_api_definition_must_match_the_target_host(dast, db):
    _verified(db, dast["org"], "example.com")
    c, pid = dast["client"], dast["project"]["id"]
    r = c.post(f"/api/v1/projects/{pid}/scans", json={
        "engine": "dast", "config": {"mode": "active", "openapi_url": "https://other.example.com/openapi.json"}})
    assert r.status_code == 422 and "same host" in r.text


@pytest.mark.parametrize("config, headers, message", [
    ({"mode": "aggressive"}, None, "passive"),
    ({"max_minutes": 999}, None, "max_minutes"),
    ({"exclude_paths": ["(unclosed"]}, None, "Invalid exclude_paths"),
    ({"target_url": "https://evil.com/"}, None, "not a verified"),
    ({}, {"X-Bad\r\nInjected": "x"}, "Invalid auth header"),
    ({}, {"Cookie": "a=b\r\nX-Evil: 1"}, "Invalid auth header"),
    ({"token": "x"}, None, "credentials"),
])
def test_dast_input_validation(dast, db, config, headers, message):
    _verified(db, dast["org"], "example.com")
    body = {"engine": "dast", "config": config}
    if headers:
        body["auth_headers"] = headers
    r = dast["client"].post(f"/api/v1/projects/{dast['project']['id']}/scans", json=body)
    assert r.status_code == 422 and message in r.text


def test_domain_removed_after_queueing_fails_the_scan(dast, db, monkeypatch):
    from jovian.worker import celery_app

    monkeypatch.setattr(celery_app.run_scan, "delay", lambda *_: None)
    domain = _verified(db, dast["org"], "example.com")
    scan = dast["client"].post(f"/api/v1/projects/{dast['project']['id']}/scans", json={"engine": "dast"}).json()
    db.delete(db.get(VerifiedDomain, domain.id))
    db.commit()
    execute_scan(scan["id"])
    row = db.get(Scan, uuid.UUID(scan["id"]))
    db.refresh(row)
    assert row.status.value == "failed" and "not a verified domain" in row.error
    assert FakeZap.instances == []  # never reached ZAP


def test_zap_busy_lock_is_respected(dast, db):
    _verified(db, dast["org"], "example.com")
    lock = events.client().lock(dast_scanner.ZAP_LOCK, timeout=60)
    assert lock.acquire(blocking=False)
    try:
        from jovian.dast import zap as zap_module

        orig = zap_module.wait_until
        dast_scanner.wait_until = lambda done, **kw: done() or False  # one try, then give up
        try:
            r = dast["client"].post(f"/api/v1/projects/{dast['project']['id']}/scans", json={"engine": "dast"})
            scan = dast["client"].get(f"/api/v1/scans/{r.json()['id']}").json()
        finally:
            dast_scanner.wait_until = orig
    finally:
        lock.release()
    assert scan["status"] == "failed" and "busy" in scan["error"]


def test_user_row_exists(db):  # sanity: fixture users are real rows
    _, body = register()
    assert db.get(User, uuid.UUID(body["user"]["id"])) is not None


def test_zap_view_calls_retry_cut_off_responses(monkeypatch):
    import http.client
    import io as _io

    from jovian.dast import zap as zap_module

    calls = []

    class Resp(_io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout):
        calls.append(req.full_url)
        if len(calls) == 1:
            raise http.client.IncompleteRead(b"{", 100)
        return Resp(b'{"alerts": [{"pluginId": "1"}]}')

    monkeypatch.setattr(zap_module.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(zap_module.ZapClient, "RETRY_DELAY_SECONDS", 0)
    client = zap_module.ZapClient(base_url="http://zap.invalid", api_key="k")
    assert client.alerts("http://site") == [{"pluginId": "1"}]
    assert len(calls) == 2 and "count=100" in calls[0]


def test_zap_actions_are_not_retried(monkeypatch):
    import http.client

    import pytest

    from jovian.dast import zap as zap_module

    calls = []

    def fake_urlopen(req, timeout):
        calls.append(req.full_url)
        raise http.client.IncompleteRead(b"", 10)

    monkeypatch.setattr(zap_module.urllib.request, "urlopen", fake_urlopen)
    client = zap_module.ZapClient(base_url="http://zap.invalid", api_key="k")
    with pytest.raises(zap_module.ZapError, match="incomplete response"):
        client.new_session()
    assert len(calls) == 1


def test_nuclei_keeps_its_share_when_zap_is_slow(monkeypatch, tmp_path):
    """A crawl that never finishes must not eat nuclei's time (it used to leave nuclei ~60 s)."""
    from jovian.scanners.base import ScanContext, ScanTarget

    class SlowZap(FakeZap):
        def spider_progress(self, scan_id):
            return 10  # never done

        def passive_queue(self):
            return 500  # never empties

    waits, nuclei_timeouts = [], []
    monkeypatch.setattr(dast_scanner, "ZapClient", SlowZap)
    def fake_wait(done, *, timeout, **k):  # one check, then "timed out", recording how long it would wait
        if done():
            return True
        waits.append(timeout)
        return False

    monkeypatch.setattr(dast_scanner, "wait_until", fake_wait)
    def fake_nuclei(self, url, mode, headers, info, timeout, ctx):
        nuclei_timeouts.append(timeout)
        return [], []

    monkeypatch.setattr(DastScanner, "_nuclei", fake_nuclei)
    monkeypatch.setattr(get_settings(), "enable_intel", False)

    ctx = ScanContext(scan_id="s1", workspace=tmp_path, _progress=lambda *a: None, _is_cancelled=lambda: False)
    target = ScanTarget(project_id="p", repo_url=None, default_branch=None, target_url="https://app.example.com/",
                        config={"target": "https://app.example.com/", "max_minutes": 5, "ajax_spider": True})
    result = DastScanner().run(target, ctx)

    split = result.artifacts["time_split_seconds"]
    assert split["nuclei"] == 150 and nuclei_timeouts == [150]
    assert 295 <= split["zap"] <= 300  # nuclei finished at once: the time it didn't use goes to ZAP
    assert waits and max(waits) <= split["zap"]  # every ZAP wait capped by ZAP's share
    assert "stop_all" in SlowZap.instances[-1].calls


def test_nuclei_runs_before_zap_on_a_fresh_target(monkeypatch, tmp_path):
    """After ZAP's crawl a small app was too slow for nuclei to find anything, so nuclei goes first."""
    from jovian.scanners.base import ScanContext, ScanTarget

    order = []

    class RecordingZap(FakeZap):
        def access(self, url):
            order.append("zap")

    monkeypatch.setattr(dast_scanner, "ZapClient", RecordingZap)
    monkeypatch.setattr(DastScanner, "_nuclei", lambda self, *a: (order.append("nuclei"), ([], []))[1])
    monkeypatch.setattr(get_settings(), "enable_intel", False)
    ctx = ScanContext(scan_id="s2", workspace=tmp_path, _progress=lambda *a: None, _is_cancelled=lambda: False)
    target = ScanTarget(project_id="p", repo_url=None, default_branch=None, target_url="https://app.example.com/",
                        config={"target": "https://app.example.com/", "max_minutes": 5})
    DastScanner().run(target, ctx)
    assert order == ["nuclei", "zap"]

