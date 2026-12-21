"""The "fix these first" list: scoring reasons, grouping into issues, and cross-engine correlation."""
import uuid
from types import SimpleNamespace

from conftest import make_project, register, run_demo_scan

from jovian.findings.priority import prioritize, score_finding, upgrade_target


def finding(engine, rule_id, severity="medium", *, cwe=(), location=None, extra=None, cvss=None, title=None):
    return SimpleNamespace(
        id=uuid.uuid4(), engine=engine, rule_id=rule_id, title=title or rule_id, severity=severity, cvss=cvss,
        cwe=list(cwe), location=location or {}, extra=extra or {},
    )


def package(cve, name, version, severity="high", fixed="2.0.0", **extra):
    return finding("sca", cve, severity, title=f"{cve} in {name} {version}",
                   location={"kind": "package", "ecosystem": "npm", "name": name, "version": version,
                             "manifest": "package-lock.json"},
                   extra={"fixed_version": fixed, **extra})


def code(rule_id, path, severity="high", cwe=("CWE-89: SQL Injection",), **extra):
    return finding("sast", rule_id, severity, cwe=cwe,
                   location={"kind": "file", "path": path, "line_start": 10}, extra=extra)


def web(rule_id, url, severity="high", cwe=("CWE-89",), parameter=None, **extra):
    return finding("dast", rule_id, severity, cwe=cwe,
                   location={"kind": "url", "method": "GET", "url": url, "parameter": parameter}, extra=extra)


def texts(issue):
    return [r["text"] for r in issue.as_dict()["reasons"]]


# --------------------------------------------------------------------------- scoring
def test_known_exploited_and_likely_beat_severity_alone():
    kev = package("CVE-2021-1", "a", "1.0.0", "high", kev=True, epss=0.7)
    plain = package("CVE-2021-2", "b", "1.0.0", "critical", epss=0.001)
    issues = prioritize([plain, kev])
    assert issues[0].primary.finding is kev
    assert "Known to be exploited in the wild (CISA KEV)" in texts(issues[0])
    assert any("EPSS 70%" in t for t in texts(issues[0]))
    assert any("Exploitation unlikely" in t for t in texts(issues[1]))


def test_confidence_and_location_move_the_score():
    traced = score_finding(code("r1", "routes/a.js", taint_tracked=True, confidence="HIGH"))
    weak = score_finding(code("r1", "routes/a.js", confidence="LOW"))
    in_tests = score_finding(code("r1", "test/routes/a.test.js"))
    vendored = score_finding(code("r1", "static/js/jquery-3.1.0.js"))
    dismissed = score_finding(code("r1", "routes/a.js", ai_triage={"verdict": "false_positive"}))
    assert traced.score > weak.score > dismissed.score
    assert in_tests.score < score_finding(code("r1", "routes/a.js")).score
    assert "In third-party or minified code" in [r.text for r in vendored.reasons]


def test_indirect_dependencies_rank_below_direct_ones():
    direct = score_finding(package("CVE-1", "a", "1.0.0", dependency="direct"))
    indirect = score_finding(package("CVE-1", "b", "1.0.0", dependency="indirect"))
    assert direct.score > indirect.score


def test_malicious_packages_rank_at_the_top():
    mal = finding("sca", "MAL-2025-1", "critical", cwe=["CWE-506"], title="Malicious package: evil 1.0.0",
                  location={"kind": "package", "ecosystem": "npm", "name": "evil", "version": "1.0.0"},
                  extra={"malicious": True})
    cve = package("CVE-1", "lodash", "1.0.0", "high", epss=0.1)
    issues = prioritize([cve, mal])
    assert issues[0].primary.finding is mal
    assert issues[0].score > issues[1].score
    assert any("malicious package" in t.lower() for t in texts(issues[0]))


def test_not_imported_only_counts_for_direct_dependencies():
    def score(**kw):
        return score_finding(package("CVE-1", "a", "1.0.0", **kw)).score

    assert score(dependency="direct", reachable="imported") > score(dependency="direct", reachable="not_imported")
    # An indirect package is loaded by another package (Express runs qs): "not imported" adds nothing there.
    assert score(dependency="indirect", reachable="not_imported") == score(dependency="indirect")


def test_logic_findings_are_in_the_list():
    flaw = finding("logic", "logic.mass-assignment", "high", cwe=["CWE-915"],
                   location={"kind": "file", "path": "a.js"}, extra={"suspected": True})
    issues = prioritize([flaw])
    assert len(issues) == 1 and issues[0].engines == ["logic"]


def test_suspected_logic_findings_are_marked_and_slightly_discounted():
    confirmed = score_finding(code("CWE-639", "routes/users.js", taint_tracked=True))  # a scanner hit
    suspected = score_finding(finding("logic", "logic.broken-object-level-authorization", "high",
                                      cwe=["CWE-639"], location={"kind": "file", "path": "routes/users.js"},
                                      extra={"suspected": True, "confidence": "low"}))
    assert any("Suspected" in r.text for r in suspected.reasons)
    assert suspected.score < confirmed.score


# --------------------------------------------------------------------------- grouping
def test_one_upgrade_is_one_issue():
    issues = prioritize([
        package("CVE-1", "lodash", "4.17.4", fixed="4.17.12"),
        package("CVE-2", "lodash", "4.17.4", fixed="4.17.21, 5.0.1"),
        package("CVE-3", "other", "1.0.0"),
    ])
    lodash = next(i for i in issues if "lodash" in i.title)
    assert len(lodash.members) == 2
    assert lodash.action == "Upgrade lodash from 4.17.4 to 4.17.21"
    assert "One upgrade fixes all 2" in texts(lodash)
    assert len(issues) == 2


def test_upgrade_advice_never_downgrades_another_copy():
    """minimist 0.0.10 and 1.2.0 installed side by side used to give "upgrade from 0.0.10, 1.2.0 to 0.2.4"."""
    issues = prioritize([package("CVE-1", "minimist", "0.0.10, 1.2.0", fixed="0.2.4, 1.2.6"),
                         package("CVE-2", "minimist", "0.0.10", fixed="0.2.1, 1.2.3")])
    assert len(issues) == 1  # one package, one piece of work, whatever the versions
    assert issues[0].action == "Upgrade minimist: 0.0.10 to 0.2.4; 1.2.0 to 1.2.6"
    partly = prioritize([package("CVE-1", "a", "1.0.0, 2.0.0", fixed="1.0.1")])[0]
    assert partly.action == "Upgrade a from 1.0.0 to 1.0.1. No full fix yet for 2.0.0"
    assert upgrade_target("2.4.24", [">=2.6.0"]) == "2.6.0"


def test_a_malicious_package_is_called_that():
    mal = finding("sca", "MAL-1", "critical", title="Malicious package: evil 1.0.0", extra={"malicious": True},
                  location={"kind": "package", "ecosystem": "npm", "name": "evil", "version": "1.0.0"})
    issue = prioritize([mal, package("CVE-1", "evil", "1.0.0", fixed="1.0.1")])[0]
    assert issue.title == "Malicious package: evil 1.0.0 (and 1 known vulnerability)"
    assert issue.action.startswith("Remove evil 1.0.0 now")


def test_upgrade_target():
    assert upgrade_target("4.17.4", ["4.17.12", "4.17.21, 5.0.1"]) == "4.17.21"
    assert upgrade_target("1.2.0", ["2.0.0"]) == "2.0.0"  # only a new major fixes it
    assert upgrade_target("3.0.0", ["2.5.0"]) is None  # no fixed version above what is installed
    assert upgrade_target("1.0.0", ["1.0.5, 0.9.9", "1.1.0"]) == "1.1.0"


def test_same_website_check_on_several_urls_is_one_issue():
    issues = prioritize([
        web("zap.10038", "http://app/", "medium", cwe=["CWE-693"]),
        web("zap.10038", "http://app/login", "medium", cwe=["CWE-693"]),
    ])
    assert len(issues) == 1 and len(issues[0].members) == 2
    assert "Found in 2 places" in texts(issues[0])


# --------------------------------------------------------------------------- correlation
def test_code_and_website_finding_on_the_same_route_merge():
    sast = code("CWE-89", "routes/search.js", taint_tracked=True)
    dast = web("zap.40018", "http://shop/rest/products/search", parameter="q")
    issues = prioritize([sast, dast])
    assert len(issues) == 1
    issue = issues[0]
    assert issue.primary.finding is sast and issue.engines == ["sast", "dast"]
    assert any(t.startswith("Confirmed on the running app: the website scan found SQL injection at "
                            "GET http://shop/rest/products/search [q]") for t in texts(issue))
    assert issue.score > score_finding(sast).score


def test_same_kind_on_another_route_is_noted_not_merged():
    issues = prioritize([code("CWE-89", "dao/users.py"), web("zap.40018", "http://shop/rest/products/search")])
    assert len(issues) == 2
    sast_issue = next(i for i in issues if i.engines == ["sast"])
    assert any("not matched to this file" in t for t in texts(sast_issue))


def test_nuclei_confirms_a_dependency_cve():
    sca = package("CVE-2021-44228", "log4j-core", "2.14.0", "critical")
    nuclei = web("CVE-2021-44228", "http://app/api", "critical", cwe=["CWE-502"])
    issues = prioritize([sca, nuclei])
    assert len(issues) == 1 and issues[0].engines == ["sca", "dast"]
    assert any("Confirmed on the running app: CVE-2021-44228 detected" in t for t in texts(issues[0]))


def test_threats_are_backed_by_code_or_website_evidence_only():
    threat = finding("threat_model", "tm.injection", "critical", cwe=["CWE-74"], title="Injection in search",
                     location={"kind": "component", "name": "api"}, extra={"likelihood": "high"})
    lonely = finding("threat_model", "tm.idor", "high", cwe=["CWE-639"], title="IDOR in profiles",
                     location={"kind": "component", "name": "api"})
    library = package("CVE-9", "lib", "1.0.0", cwe=None)
    library.cwe = ["CWE-639"]  # a library CVE of the same kind is a different flaw
    issues = {i.primary.finding.rule_id: i for i in prioritize([threat, lonely, library, code("CWE-89", "a.js")])}
    assert any(t.startswith("Backed by a scanner finding") for t in texts(issues["tm.injection"]))
    assert any(t.startswith("Design-level threat") for t in texts(issues["tm.idor"]))


# --------------------------------------------------------------------------- API
def test_priorities_endpoint(db):
    client, _ = register()
    project = make_project(client)
    run_demo_scan(client, project["id"])
    body = client.get(f"/api/v1/projects/{project['id']}/priorities", params={"limit": 5}).json()
    assert body["total_findings"] >= 1 and body["total_issues"] >= 1
    first = body["issues"][0]
    assert {"id", "title", "score", "severity", "engines", "reasons", "finding_ids", "where"} <= set(first)
    assert first["score"] == max(i["score"] for i in body["issues"])
    assert all(r["effect"] in ("up", "down", "info") for r in first["reasons"])


def test_priorities_need_access(db):
    owner, _ = register()
    project = make_project(owner)
    stranger, _ = register()
    assert stranger.get(f"/api/v1/projects/{project['id']}/priorities").status_code == 404
