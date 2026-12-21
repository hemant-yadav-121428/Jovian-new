"""SCA engine: report parsing, intel enrichment, and the full API flow with Trivy stubbed."""
import io
import json
import uuid
import zipfile
from pathlib import Path

import pytest
from conftest import make_project, new_client, org_id_of, register
from sqlalchemy import select

from jovian.config import get_settings
from jovian.intel import enrich_findings, epss_scores, kev_catalog
from jovian.models import AuditEvent, Scan
from jovian.models.enums import Severity
from jovian.scanners.trivy_sca import TrivyScanner, parse_trivy_report
from jovian.scans import events
from jovian.scans.secrets import _key as secret_key

FIXTURE = json.loads((Path(__file__).parent / "fixtures" / "trivy_report.json").read_text())


# --------------------------------------------------------------------------- parsing
def test_parse_trivy_report():
    findings = {f.rule_id: f for f in parse_trivy_report(FIXTURE)}
    assert set(findings) == {"CVE-2021-44228", "GHSA-xxxx-yyyy-zzzz", "CVE-2022-0001"}

    log4 = findings["CVE-2021-44228"]
    assert log4.severity == Severity.CRITICAL
    assert log4.cvss == 10.0  # NVD preferred over GHSA
    assert log4.cwe == ["CWE-502"]
    assert log4.location == {"kind": "package", "ecosystem": "pip", "name": "examplelib",
                             "version": "1.0.0", "manifest": "requirements.txt"}
    assert "Upgrade examplelib from 1.0.0 to 1.0.1, 2.0.0" in log4.remediation
    assert log4.extra["purl"] == "pkg:pypi/examplelib@1.0.0"
    assert log4.title.startswith("CVE-2021-44228 in examplelib 1.0.0: Remote code")

    unknown = findings["GHSA-xxxx-yyyy-zzzz"]
    assert unknown.severity == Severity.MEDIUM  # UNKNOWN is not treated as safe
    assert unknown.cvss == 5.5
    assert "No fixed version" in unknown.remediation

    left_pad = findings["CVE-2022-0001"]
    assert left_pad.location["manifest"] == "frontend/package-lock.json"
    # Two installed versions of the same package + CVE in one lockfile -> one finding listing both.
    assert left_pad.extra["installed_versions"] == ["1.0.0", "1.1.0"]
    assert left_pad.location["version"] == "1.0.0, 1.1.0"
    assert left_pad.extra["dependency"] == "direct"  # one copy is direct, the other indirect
    assert unknown.extra["dependency"] == "indirect"
    assert log4.extra["dependency"] is None  # Trivy didn't say


def test_parse_empty_report():
    assert parse_trivy_report({"Results": None}) == []
    assert parse_trivy_report({}) == []


# --------------------------------------------------------------------------- intel
KEV_FEED = {"vulnerabilities": [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "dueDate": "2021-12-24",
                                 "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "Log4Shell"}]}


def fake_fetch(calls):
    def fetch(url):
        calls.append(url)
        if "known_exploited" in url:
            return json.dumps(KEV_FEED).encode()
        cves = url.split("cve=", 1)[1].split("&", 1)[0].replace("%2C", ",").split(",")
        data = [{"cve": c, "epss": "0.97", "percentile": "0.999", "date": "2026-12-14"}
                for c in cves if c == "CVE-2021-44228"]
        return json.dumps({"data": data}).encode()
    return fetch


def test_enrichment_adds_kev_and_epss_and_caches():
    findings = parse_trivy_report(FIXTURE)
    calls: list[str] = []
    stats = enrich_findings(findings, fake_fetch(calls))
    by_id = {f.rule_id: f for f in findings}
    assert by_id["CVE-2021-44228"].extra["kev"] is True
    assert by_id["CVE-2021-44228"].extra["kev_details"]["name"] == "Log4Shell"
    assert by_id["CVE-2021-44228"].extra["epss"] == 0.97
    assert by_id["CVE-2022-0001"].extra["kev"] is False
    assert "epss" not in by_id["CVE-2022-0001"].extra
    assert "kev" not in by_id["GHSA-xxxx-yyyy-zzzz"].extra  # not a CVE
    assert stats == {"cves": 2, "kev_matches": 1, "epss_scored": 1, "errors": []}

    # Second run is served from Redis, including the remembered EPSS miss.
    calls.clear()
    enrich_findings(parse_trivy_report(FIXTURE), fake_fetch(calls))
    assert calls == []


def test_enrichment_failure_is_not_fatal():
    def broken(url):
        raise OSError("network down")

    findings = parse_trivy_report(FIXTURE)
    stats = enrich_findings(findings, broken)
    assert len(stats["errors"]) == 2
    assert all("kev" not in f.extra for f in findings)


def test_epss_batches_large_requests():
    calls: list[str] = []
    cves = [f"CVE-2020-{n:05d}" for n in range(250)]
    epss_scores(cves, fake_fetch(calls))
    assert len(calls) == 3


def test_kev_catalog_shape():
    catalog = kev_catalog(fake_fetch([]))
    assert catalog["CVE-2021-44228"]["due_date"] == "2021-12-24"


# --------------------------------------------------------------------------- API flow (Trivy stubbed)
def _zip_bytes(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


@pytest.fixture
def stub_trivy(monkeypatch):
    """Replace the Trivy binary with the fixture report (and record what was scanned)."""
    from jovian.scanners import registry

    seen = {}
    report = {"current": FIXTURE}

    def fake_run(self, args, ctx):
        out = Path(args[args.index("--output") + 1])
        seen["source"] = Path(args[-1])
        if "cyclonedx" in args:
            out.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "examplelib"}]}))
        else:
            out.write_text(json.dumps(report["current"]))

    from jovian.scanners import trivy_sca

    monkeypatch.setattr(TrivyScanner, "_run", fake_run)
    monkeypatch.setattr(registry, "trivy_available", lambda: True)
    monkeypatch.setattr(get_settings(), "enable_intel", False)
    monkeypatch.setattr(get_settings(), "upload_dir", "/tmp/jovian-test-uploads")  # noqa: S108
    # Never hit the real OSV network from tests; per-test override via report["malicious"].
    report["malicious"] = {}
    report["osv_errors"] = []
    monkeypatch.setattr(trivy_sca, "advisory_ids", lambda packages: (report["malicious"], report["osv_errors"]))
    return {"seen": seen, "report": report}


def _upload(client, project_id, data: bytes, name="code.zip"):
    return client.post(f"/api/v1/projects/{project_id}/uploads", files={"file": (name, data, "application/zip")})


def test_sca_scan_from_upload_end_to_end(stub_trivy):
    client, _ = register()
    project = make_project(client)
    up = _upload(client, project["id"], _zip_bytes({"app/requirements.txt": "examplelib==1.0.0\n"}))
    assert up.status_code == 201, up.text
    assert up.json()["size_bytes"] > 0 and len(up.json()["sha256"]) == 64

    r = client.post(f"/api/v1/projects/{project['id']}/scans",
                    json={"engine": "sca", "config": {"source": {"type": "upload", "upload_id": up.json()["id"]}}})
    assert r.status_code == 202, r.text
    scan = client.get(f"/api/v1/scans/{r.json()['id']}").json()
    assert scan["status"] == "succeeded", scan["error"]
    assert scan["summary"]["total"] == 3
    assert (stub_trivy["seen"]["source"] / "requirements.txt").exists() is False  # workspace cleaned up
    assert stub_trivy["seen"]["source"].name == "app"  # single top folder unwrapped

    findings = client.get(f"/api/v1/projects/{project['id']}/findings").json()["items"]
    assert findings[0]["severity"] == "critical"
    assert findings[0]["extra"]["fixed_version"] == "1.0.1, 2.0.0"

    sbom = client.get(f"/api/v1/scans/{scan['id']}/sbom")
    assert sbom.status_code == 200 and sbom.json()["bomFormat"] == "CycloneDX"


def test_scan_flags_malicious_packages_and_reachability(stub_trivy):
    from jovian.sca.osv import Pkg

    client, _ = register()
    project = make_project(client)
    # Source that imports left-pad (a vulnerable npm package in the fixture) but not examplelib.
    files = {"app/index.js": "import pad from 'left-pad';\n", "app/requirements.txt": "examplelib==1.0.0\n"}
    up = _upload(client, project["id"], _zip_bytes(files)).json()
    stub_trivy["report"]["malicious"] = {Pkg("npm", "left-pad", "1.0.0"): ["MAL-2025-9"]}

    r = client.post(f"/api/v1/projects/{project['id']}/scans",
                    json={"engine": "sca", "config": {"source": {"type": "upload", "upload_id": up["id"]}}})
    scan = client.get(f"/api/v1/scans/{r.json()['id']}").json()
    assert scan["status"] == "succeeded", scan["error"]

    items = {f["rule_id"]: f for f in client.get(f"/api/v1/projects/{project['id']}/findings").json()["items"]}
    mal = items["MAL-2025-9"]
    assert mal["severity"] == "critical" and mal["extra"]["malicious"] is True
    # left-pad is imported in the JS; examplelib (pip) can't be confirmed from import names.
    assert items["CVE-2022-0001"]["extra"]["reachable"] == "imported"
    assert items["CVE-2021-44228"]["extra"]["reachable"] == "unknown"


def test_license_policy_raises_findings(stub_trivy):
    client, _ = register()
    project = make_project(client)
    client.patch(f"/api/v1/projects/{project['id']}",
                 json={"license_policy": {"denied_categories": ["restricted"], "denied_licenses": []}})
    report = json.loads(json.dumps(FIXTURE))
    report["Results"].append({"Target": "package-lock.json", "Type": "npm", "Class": "license", "Licenses": [
        {"PkgName": "gpl-lib", "Name": "GPL-3.0", "Category": "restricted"},
        {"PkgName": "mit-lib", "Name": "MIT", "Category": "notice"},
    ]})
    stub_trivy["report"]["current"] = report
    up = _upload(client, project["id"], _zip_bytes({"requirements.txt": "x"})).json()
    r = client.post(f"/api/v1/projects/{project['id']}/scans",
                    json={"engine": "sca", "config": {"source": {"type": "upload", "upload_id": up["id"]}}})
    scan = client.get(f"/api/v1/scans/{r.json()['id']}").json()
    assert scan["status"] == "succeeded", scan["error"]
    items = {f["rule_id"]: f for f in client.get(f"/api/v1/projects/{project['id']}/findings").json()["items"]}
    assert "license.GPL-3.0" in items and "license.MIT" not in items  # only the denied category
    assert items["license.GPL-3.0"]["severity"] == "high"


def _sca_scan(client, project, upload_id):
    r = client.post(f"/api/v1/projects/{project['id']}/scans",
                    json={"engine": "sca", "config": {"source": {"type": "upload", "upload_id": upload_id}}})
    return client.get(f"/api/v1/scans/{r.json()['id']}").json()


def test_recheck_compares_with_what_osv_said_at_scan_time(stub_trivy, monkeypatch, db):
    """OSV answers with GHSA ids where our findings have CVE ids: comparing those made every old issue "new"."""
    from jovian.sca import recheck
    from jovian.sca.osv import Pkg

    client, _ = register()
    project = make_project(client)
    up = _upload(client, project["id"], _zip_bytes({"requirements.txt": "x"})).json()
    pkg = Pkg("npm", "left-pad", "1.0.0")
    stub_trivy["report"]["malicious"] = {pkg: ["GHSA-old"]}
    _sca_scan(client, project, up["id"])
    url = f"/api/v1/projects/{project['id']}/sca/recheck"

    monkeypatch.setattr(recheck, "advisory_ids", lambda packages, fetch: ({pkg: ["GHSA-old"]}, []))
    assert client.get(url).json()["new_count"] == 0  # nothing changed since the scan
    monkeypatch.setattr(recheck, "advisory_ids", lambda packages, fetch: ({pkg: ["GHSA-old", "MAL-2026-5"]}, []))
    body = client.get(url).json()
    assert [a["id"] for a in body["new"]] == ["MAL-2026-5"] and body["malicious_count"] == 1
    monkeypatch.setattr(recheck, "advisory_ids", lambda packages, fetch: ({}, ["OSV batch failed"]))
    assert client.get(url).json()["status"] == "incomplete"  # not "no new advisories"

    scan = db.query(Scan).order_by(Scan.created_at.desc()).first()
    scan.artifacts = {k: v for k, v in scan.artifacts.items() if k != "osv_ids"}
    db.commit()
    assert client.get(url).json()["status"] == "no_baseline"


def test_osv_outage_does_not_close_a_malicious_package(stub_trivy):
    from jovian.sca.osv import Pkg

    client, _ = register()
    project = make_project(client)
    up = _upload(client, project["id"], _zip_bytes({"requirements.txt": "x"})).json()
    stub_trivy["report"]["malicious"] = {Pkg("npm", "left-pad", "1.0.0"): ["MAL-2025-9"]}
    _sca_scan(client, project, up["id"])
    stub_trivy["report"]["malicious"], stub_trivy["report"]["osv_errors"] = {}, ["OSV batch failed: URLError"]
    scan = _sca_scan(client, project, up["id"])
    assert "incomplete" in scan["summary"]["warnings"][0]
    items = {f["rule_id"]: f for f in client.get(f"/api/v1/projects/{project['id']}/findings").json()["items"]}
    assert items["MAL-2025-9"]["status"] == "open"


def test_upgrade_then_rescan_marks_fixed(stub_trivy):
    client, _ = register()
    project = make_project(client)
    up = _upload(client, project["id"], _zip_bytes({"requirements.txt": "x"})).json()
    body = {"engine": "sca", "config": {"source": {"type": "upload", "upload_id": up["id"]}}}
    client.post(f"/api/v1/projects/{project['id']}/scans", json=body)

    upgraded = json.loads(json.dumps(FIXTURE))
    upgraded["Results"][0]["Vulnerabilities"] = upgraded["Results"][0]["Vulnerabilities"][1:]  # examplelib upgraded
    stub_trivy["report"]["current"] = upgraded
    second = client.post(f"/api/v1/projects/{project['id']}/scans", json=body).json()
    second = client.get(f"/api/v1/scans/{second['id']}").json()
    assert second["summary"]["fixed"] == 1
    fixed = client.get(f"/api/v1/projects/{project['id']}/findings", params={"status": "fixed"}).json()["items"]
    assert [f["rule_id"] for f in fixed] == ["CVE-2021-44228"]


def test_private_repo_token_is_used_once_and_never_stored(stub_trivy, monkeypatch, db):
    from jovian.scans import runner

    captured = {}

    def fake_clone(url, dest, *, branch=None, token=None):
        captured.update(url=url, branch=branch, token=token)
        dest.mkdir(parents=True)
        (dest / "requirements.txt").write_text("x")
        return dest

    monkeypatch.setattr(runner, "clone_repo", fake_clone)
    client, _ = register()
    project = make_project(client)
    client.patch(f"/api/v1/projects/{project['id']}", json={"repo_url": "https://github.com/example/private-app",
                                                           "default_branch": "develop"})
    r = client.post(f"/api/v1/projects/{project['id']}/scans",
                    json={"engine": "sca", "access_token": "ghp_TOPSECRET"})
    assert r.status_code == 202, r.text
    assert "TOPSECRET" not in r.text
    assert captured == {"url": "https://github.com/example/private-app", "branch": "develop", "token": "ghp_TOPSECRET"}

    scan = db.get(Scan, uuid.UUID(r.json()["id"]))
    assert "TOPSECRET" not in json.dumps(scan.config)
    assert events.client().exists(secret_key(scan.id)) == 0  # consumed
    audit = db.scalar(select(AuditEvent).where(AuditEvent.action == "scan.start"))
    assert audit.data["private_repo_token"] is True and "TOPSECRET" not in json.dumps(audit.data)


@pytest.mark.parametrize(
    "config, message",
    [
        ({"source": {"type": "repo", "url": "http://github.com/a/b"}}, "https"),
        ({"source": {"type": "repo", "url": "https://127.0.0.1/a/b"}}, "non-public"),
        ({"source": {"type": "upload", "upload_id": str(uuid.uuid4())}}, "Upload not found"),
        ({"source": {"type": "svn"}}, "source.type"),
        ({"source": {"type": "repo", "url": "https://github.com/a/b", "token": "x"}}, "credentials"),
        ({}, "No repository"),
    ],
)
def test_sca_scan_input_validation(stub_trivy, config, message):
    client, _ = register()
    project = make_project(client)
    r = client.post(f"/api/v1/projects/{project['id']}/scans", json={"engine": "sca", "config": config})
    assert r.status_code == 422
    assert message in r.text


def test_uploads_are_validated_and_scoped(stub_trivy, monkeypatch):
    alice, _ = register()
    bob, _ = register()
    project = make_project(alice)
    assert _upload(alice, project["id"], b"not a zip at all").status_code == 422
    assert _upload(bob, project["id"], _zip_bytes({"a": "b"})).status_code == 404

    monkeypatch.setattr(get_settings(), "max_upload_mb", 1)
    big = b"PK\x03\x04" + b"0" * (2 * 1024 * 1024)
    assert _upload(alice, project["id"], big).status_code == 413

    # Bob can't scan Alice's upload from his own project.
    up = _upload(alice, project["id"], _zip_bytes({"a": "b"})).json()
    bob_project = bob.post("/api/v1/projects", json={"organization_id": org_id_of(bob), "name": "b"}).json()
    r = bob.post(f"/api/v1/projects/{bob_project['id']}/scans",
                 json={"engine": "sca", "config": {"source": {"type": "upload", "upload_id": up["id"]}}})
    assert r.status_code == 422 and "Upload not found" in r.text


def test_sbom_missing_for_non_sca_scan():
    client, _ = register()
    project = make_project(client)
    scan = client.post(f"/api/v1/projects/{project['id']}/scans", json={"engine": "demo"}).json()
    assert client.get(f"/api/v1/scans/{scan['id']}/sbom").status_code == 404
    assert new_client().get(f"/api/v1/scans/{scan['id']}/sbom").status_code == 401
