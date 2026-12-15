from dataclasses import replace

from jovian.findings.fingerprint import fingerprint
from jovian.models.enums import Engine, Severity
from jovian.scanners.base import FindingData

BASE = FindingData(
    rule_id="r1",
    title="t",
    severity=Severity.HIGH,
    location={"kind": "file", "path": "src/app.py", "line_start": 10},
    snippet="eval(user_input)",
)


def fp(f: FindingData, engine: Engine = Engine.SAST) -> str:
    return fingerprint(engine, f)


def test_line_shift_keeps_fingerprint_when_snippet_known():
    moved = replace(BASE, location={**BASE.location, "line_start": 99})
    assert fp(moved) == fp(BASE)


def test_whitespace_and_path_style_are_normalized():
    reformatted = replace(
        BASE,
        snippet="eval( user_input )\n   ",
        location={"kind": "file", "path": "./src\\app.py", "line_start": 10},
    )
    assert fp(reformatted) == fp(BASE)
    assert fp(replace(BASE, snippet="eval(other_input)")) != fp(BASE)


def test_without_snippet_line_distinguishes_hits():
    a = replace(BASE, snippet=None)
    b = replace(a, location={**a.location, "line_start": 11})
    assert fp(a) != fp(b)


def test_different_file_rule_or_engine_differs():
    assert fp(replace(BASE, location={**BASE.location, "path": "src/other.py"})) != fp(BASE)
    assert fp(replace(BASE, rule_id="r2")) != fp(BASE)
    assert fp(BASE, Engine.DAST) != fp(BASE)


def test_package_version_excluded():
    pkg = FindingData(rule_id="CVE-1", title="t", severity=Severity.HIGH,
                      location={"kind": "package", "ecosystem": "PyPI", "name": "Requests", "version": "2.0"})
    upgraded = replace(pkg, location={**pkg.location, "version": "2.1"})
    assert fp(pkg, Engine.SCA) == fp(upgraded, Engine.SCA)
    assert fp(replace(pkg, location={**pkg.location, "name": "urllib3"}), Engine.SCA) != fp(pkg, Engine.SCA)


def test_url_query_values_ignored_but_names_kept():
    u = FindingData(rule_id="xss", title="t", severity=Severity.MEDIUM,
                    location={"kind": "url", "method": "get",
                              "url": "https://A.example/search?q=1&page=2", "parameter": "q"})
    same = replace(u, location={**u.location, "url": "https://a.example/search?page=9&q=zzz"})
    other_param = replace(u, location={**u.location, "url": "https://a.example/search?term=1"})
    assert fp(u, Engine.DAST) == fp(same, Engine.DAST)
    assert fp(u, Engine.DAST) != fp(other_param, Engine.DAST)
