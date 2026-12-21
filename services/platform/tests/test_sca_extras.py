"""Step 4 SCA additions: malicious packages (OSV), reachability, licences, and SBOM re-check."""
import json

from jovian.sca.licenses import COPYLEFT_PRESET, LicenseItem, LicensePolicy, parse_license_results, violations
from jovian.sca.osv import Pkg, advisory_ids, only_malicious, osv_ecosystem
from jovian.sca.reachability import reachability, scan_imports
from jovian.sca.recheck import new_advisories, packages_from_sbom
from jovian.scanners.trivy_sca import license_findings, malicious_findings


# --------------------------------------------------------------------------- OSV
def _osv_fetch(mapping):
    """Fake OSV querybatch: mapping {(ecosystem,name,version): [ids]}."""
    calls = []

    def fetch(body):
        queries = json.loads(body)["queries"]
        calls.append(len(queries))
        results = []
        for q in queries:
            key = (q["package"]["ecosystem"], q["package"]["name"], q["version"])
            results.append({"vulns": [{"id": i} for i in mapping.get(key, [])]})
        return json.dumps({"results": results}).encode()

    fetch.calls = calls
    return fetch


def test_osv_ecosystem_mapping():
    assert osv_ecosystem("npm") == "npm" and osv_ecosystem("pip") == "PyPI" and osv_ecosystem("gomod") == "Go"
    assert osv_ecosystem("pypi") == "PyPI"  # purl type too
    assert osv_ecosystem("unknown-thing") is None


def test_advisory_ids_skips_unmappable_and_batches():
    pkgs = [Pkg("npm", "a", "1.0.0"), Pkg("weird", "b", "1.0.0"), Pkg("npm", "a", "1.0.0")]  # dup + unmappable
    fetch = _osv_fetch({("npm", "a", "1.0.0"): ["CVE-1", "MAL-2"]})
    found, errors = advisory_ids(pkgs, fetch)
    assert found == {Pkg("npm", "a", "1.0.0"): ["CVE-1", "MAL-2"]} and errors == []
    assert fetch.calls == [1]  # one query (dedup + unmappable dropped)


def test_only_malicious_keeps_mal_ids():
    evil, ok = Pkg("npm", "evil", "1.1.6"), Pkg("npm", "ok", "1.0.0")
    assert only_malicious({evil: ["MAL-2025-1", "CVE-9"], ok: ["CVE-1"]}) == {evil: ["MAL-2025-1"]}


def test_osv_can_be_turned_off(monkeypatch):
    from jovian.config import get_settings

    monkeypatch.setattr(get_settings(), "enable_osv", False)
    found, errors = advisory_ids([Pkg("npm", "private-lib", "1.0.0")])  # no fetch given: would go to osv.dev
    assert found == {} and "turned off" in errors[0]


def test_malicious_findings_are_critical():
    found = {Pkg("npm", "evil", "1.1.6"): ["MAL-2025-1"]}
    f = malicious_findings(found, {("npm", "evil"): "package-lock.json"})[0]
    assert f.severity.value == "critical" and f.rule_id == "MAL-2025-1"
    assert f.extra["malicious"] is True and f.location["manifest"] == "package-lock.json"
    assert f.cwe == ["CWE-506"]


# --------------------------------------------------------------------------- reachability
JS_SOURCE = {"app/index.js": "const _ = require('lodash');\nimport x from 'left-pad';\n",
             "app/node_modules/dep/i.js": "require('hidden-should-be-skipped')"}
PY_SOURCE = {"app/main.py": "import requests\nfrom django.db import models\n"}


def test_js_reachability_is_confident(tmp_path):
    for name, text in JS_SOURCE.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    corpus = scan_imports(tmp_path)
    assert "hidden-should-be-skipped" not in corpus["js"]  # node_modules skipped
    assert reachability("npm", "lodash", corpus) == "imported"
    assert reachability("npm", "left-pad", corpus) == "imported"
    assert reachability("npm", "unused-pkg", corpus) == "not_imported"


def test_unread_code_means_unknown_not_unimported(tmp_path, monkeypatch):
    from jovian.sca import reachability as module

    root = tmp_path / "build"  # a skipped name *above* the source must not hide the whole project
    root.mkdir()
    (root / "a.js").write_text("require('lodash')")
    assert reachability("npm", "lodash", scan_imports(root)) == "imported"
    monkeypatch.setattr(module, "_MAX_FILES", 1)
    assert reachability("npm", "left-pad", scan_imports(root)) == "unknown"


def test_python_reachability_is_cautious(tmp_path):
    (tmp_path / "main.py").write_text(PY_SOURCE["app/main.py"])
    corpus = scan_imports(tmp_path)
    assert reachability("pip", "requests", corpus) == "imported"
    # PyPI name often differs from the import name, so a miss is "unknown", not "not_imported".
    assert reachability("pip", "some-unused-lib", corpus) == "unknown"


# --------------------------------------------------------------------------- licences
LICENSE_REPORT = {"Results": [{"Target": "package-lock.json", "Type": "npm", "Class": "license", "Licenses": [
    {"PkgName": "gpl-lib", "Name": "GPL-3.0", "Category": "restricted"},
    {"PkgName": "mit-lib", "Name": "MIT", "Category": "notice"},
    {"Name": "Apache-2.0", "FilePath": "LICENSE"},  # file-level, not a dependency -> ignored
]}]}


def test_license_policy_flags_only_denied():
    items = parse_license_results(LICENSE_REPORT)
    assert len(items) == 2  # the file-level licence is dropped
    policy = LicensePolicy.from_config({"denied_categories": COPYLEFT_PRESET})
    bad = violations(items, policy)
    assert [i.package for i in bad] == ["gpl-lib"]
    # By explicit SPDX id, too.
    assert violations(items, LicensePolicy.from_config({"denied_licenses": ["mit"]}))[0].package == "mit-lib"
    # No policy -> nothing flagged.
    assert violations(items, LicensePolicy.from_config(None)) == []


def test_license_findings_severity_from_category():
    items = [LicenseItem("gpl-lib", "GPL-3.0", "restricted", "package-lock.json", "npm")]
    f = license_findings(items, LicensePolicy.from_config({"denied_categories": ["restricted"]}))[0]
    assert f.severity.value == "high" and f.rule_id == "license.GPL-3.0"
    assert f.extra["license"] == "GPL-3.0" and f.extra["kind"] == "license"


# --------------------------------------------------------------------------- SBOM re-check
SBOM = {"bomFormat": "CycloneDX", "components": [
    {"name": "lodash", "purl": "pkg:npm/lodash@2.4.2"},
    {"name": "django", "purl": "pkg:pypi/django@2.2.0"},
    {"name": "mod", "purl": "pkg:golang/github.com%2Ffoo%2Fbar@v1.2.3"},
]}


def test_packages_from_sbom_parses_purls():
    pkgs = {(p.ecosystem, p.name, p.version) for p in packages_from_sbom(SBOM)}
    assert ("npm", "lodash", "2.4.2") in pkgs
    assert ("pypi", "django", "2.2.0") in pkgs
    assert ("golang", "github.com/foo/bar", "v1.2.3") in pkgs  # decoded namespace


def test_new_advisories_excludes_already_known():
    fetch = _osv_fetch({
        ("npm", "lodash", "2.4.2"): ["CVE-OLD", "CVE-NEW"],
        ("PyPI", "django", "2.2.0"): ["MAL-2026-1"],
    })
    new, errors = new_advisories(SBOM, known_ids={"CVE-OLD"}, fetch=fetch)
    ids = [a["id"] for a in new]
    assert "CVE-OLD" not in ids and "CVE-NEW" in ids and "MAL-2026-1" in ids
    assert new[0]["malicious"] is True  # malicious sorted first
    assert errors == []
