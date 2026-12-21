"""The accuracy benchmark's own logic: matching and scoring must be right, or every number is wrong."""
from pathlib import Path

from jovian.benchmark.score import score_items, score_owasp_benchmark
from jovian.benchmark.truth import BenchmarkCase, TruthItem, load_suites
from jovian.models.enums import Severity
from jovian.scanners.base import FindingData


def _file_finding(path, line, cwe, rule="r"):
    return FindingData(rule_id=rule, title="t", severity=Severity.HIGH, cwe=[f"CWE-{cwe}: something"],
                       location={"kind": "file", "path": path, "line_start": line, "line_end": line})


def test_file_items_match_on_path_line_window_and_cwe():
    item = TruthItem(id="x", label="vuln", path="app/a.js", lines=(10, 10), cwe={95})
    assert item.matches(_file_finding("app/a.js", 12, 95))  # within the 3-line tolerance
    assert not item.matches(_file_finding("app/a.js", 20, 95))  # too far away
    assert not item.matches(_file_finding("app/a.js", 10, 79))  # wrong kind of issue
    assert not item.matches(_file_finding("app/b.js", 10, 95))  # wrong file


def test_item_scores_count_found_missed_false_positives_and_unlabelled():
    items = [
        TruthItem(id="eval", label="vuln", path="a.js", lines=(5, 5), cwe={95}),
        TruthItem(id="idor", label="vuln", kind="logic", path="b.js", cwe={639}),
        TruthItem(id="trap", label="safe", path="c.html", cwe={352}),
    ]
    findings = [_file_finding("a.js", 5, 95), _file_finding("a.js", 6, 95),  # two reports of the same issue
                _file_finding("c.html", 1, 352), _file_finding("d.js", 1, 89)]
    s = score_items(findings, items).summary()
    assert s["found"] == 1 and s["vulns"] == 2 and s["recall"] == 0.5
    assert s["true_positives"] == 2 and s["false_positives"] == 1 and s["unlabelled"] == 1
    assert s["precision"] == round(2 / 3, 4) and s["precision_strict"] == 0.5
    assert s["recall_by_kind"] == {"logic": 0.0, "pattern": 1.0}
    # Suites whose unlabelled findings are expected to be real (old pinned packages) report no strict precision.
    assert score_items(findings, items).summary(strict=False)["precision_strict"] is None


def test_package_and_threat_items():
    dep = TruthItem(id="d", label="vuln", kind="dependency", package="PyYAML", vuln_id="CVE-2020-14343")
    f = FindingData(rule_id="CVE-2020-14343", title="t", severity=Severity.HIGH,
                    location={"kind": "package", "name": "pyyaml", "version": "5.3.1"})
    assert dep.matches(f)
    threat = TruthItem(id="t", label="vuln", kind="threat", threat_types={"session-hijacking"}, title="csrf")
    by_type = FindingData(rule_id="tm.x", title="Cookie theft", severity=Severity.HIGH, location={},
                          extra={"threat_type": "session-hijacking"})
    by_title = FindingData(rule_id="tm.y", title="Cross-site request forgery (CSRF) on forms", severity=Severity.HIGH,
                           location={}, extra={"threat_type": "unvalidated-input"})
    assert threat.matches(by_type) and threat.matches(by_title)


def test_owasp_benchmark_scoring_is_tpr_minus_fpr_per_category():
    cases = {
        "BenchmarkTest00001": BenchmarkCase("BenchmarkTest00001", "sqli", True, 89),
        "BenchmarkTest00002": BenchmarkCase("BenchmarkTest00002", "sqli", False, 89),
        "BenchmarkTest00003": BenchmarkCase("BenchmarkTest00003", "xss", True, 79),
        "BenchmarkTest00004": BenchmarkCase("BenchmarkTest00004", "xss", False, 79),
    }
    p = "src/main/java/org/owasp/benchmark/testcode/{}.java"
    findings = [
        _file_finding(p.format("BenchmarkTest00001"), 1, 89),  # sqli real: TP
        _file_finding(p.format("BenchmarkTest00002"), 1, 89),  # sqli safe: FP
        _file_finding(p.format("BenchmarkTest00004"), 1, 89),  # wrong category for this case: ignored
    ]
    s = score_owasp_benchmark(findings, cases)
    assert s["categories"]["sqli"] == {"tpr": 1.0, "fpr": 1.0, "youden": 0.0, "tp": 1, "fn": 0, "fp": 1, "tn": 0}
    assert s["categories"]["xss"]["youden"] == 0.0 and s["categories"]["xss"]["tn"] == 1
    assert s["score"] == 0.0 and s["precision"] == 0.5 and s["recall"] == 0.5


def test_all_suites_load_and_pin_their_sources():
    suites = load_suites()
    assert {"owasp-benchmark-java", "nodegoat-sast", "nodegoat-threats", "sca-mixed",
            "juice-shop-dast-passive"} <= set(suites)
    for s in suites.values():
        if "repo" in s.source:
            assert len(s.source["commit"]) == 40, s.name
        if "fixture" in s.source:
            assert (Path(__file__).resolve().parents[1] / "benchmarks" / s.source["fixture"]).is_dir()
        assert s.truth_format == "owasp-benchmark" or any(i.label == "vuln" for i in s.items), s.name


def test_triage_evaluation_never_sends_secret_findings(monkeypatch, tmp_path):
    from jovian.benchmark.runner import evaluate_triage

    sent = []

    class Gateway:
        def complete(self, request):
            sent.append(request)
            return type("R", (), {"content": '{"verdict": "true_positive", "confidence": 0.9, '
                                             '"explanation": "x", "fix": ""}'})()

    (tmp_path / "a.js").write_text("eval(x)\n")
    code = _file_finding("a.js", 1, 95, rule="CWE-95")
    secret = _file_finding("config.js", 1, 798, rule="secret.generic-api-key")
    result = evaluate_triage([(code, True), (secret, True)], tmp_path, Gateway(), sample=10)
    assert len(sent) == 1 and result["sample"] == 1



def test_strip_comments_keeps_code_and_line_numbers():
    from jovian.benchmark.runner import strip_comments

    code = 'a();\n/* Fix for A7\n isAdmin */\nget("http://x/y"); // hint\n<!-- csrf\n-->\nb();'
    out = strip_comments(code)
    assert "Fix" not in out and "hint" not in out and "csrf" not in out
    assert 'get("http://x/y");' in out and out.count("\n") == code.count("\n")


def test_a_flaw_can_be_labelled_in_more_than_one_place():
    from jovian.benchmark.truth import _item

    item = _item({"id": "x", "cwe": [862], "where": [{"path": "routes.js", "lines": 55}, {"path": "handler.js"}]})
    def at(path, line, cwe="CWE-862"):
        return FindingData(rule_id="r", title="t", severity=Severity.HIGH, cwe=[cwe],
                           location={"kind": "file", "path": path, "line_start": line})
    assert item.matches(at("routes.js", 56)) and item.matches(at("handler.js", 400))
    assert not item.matches(at("routes.js", 90)) and not item.matches(at("handler.js", 1, "CWE-79"))
