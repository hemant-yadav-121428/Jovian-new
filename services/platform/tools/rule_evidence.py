"""Per-rule evidence from the OWASP Benchmark: which rules the confidence filter drops, and how precise they are.

Usage (platform container):  python tools/rule_evidence.py
Prints rules that are dropped by default (LOW confidence, below ERROR) with their true/false positives
on the Benchmark, to decide which to keep (jovian/scanners/sast_policy.py).
"""
import json
from pathlib import Path

import yaml

from jovian.benchmark.runner import prepare_source, run_engine
from jovian.benchmark.score import score_owasp_benchmark
from jovian.benchmark.truth import load_owasp_benchmark, load_suites
from jovian.config import get_settings

suite = load_suites()["owasp-benchmark-java-all-rules"]
source = prepare_source(suite)
findings, _ = run_engine(suite, source)
scores = score_owasp_benchmark(findings, load_owasp_benchmark(source / suite.truth_file))

meta: dict[str, tuple[str, str]] = {}
for path in Path(get_settings().sast_rules_dir).rglob("*.yaml"):
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (yaml.YAMLError, UnicodeDecodeError):
        continue
    for rule in doc.get("rules", []) if isinstance(doc, dict) else []:
        m = rule.get("metadata") or {}
        meta[rule.get("id", "")] = (str(m.get("confidence", "")).upper(), str(rule.get("severity", "")).upper())

rows = []
for rule, s in scores["rules"].items():
    short = rule.rsplit(".", 1)[-1]
    conf, sev = meta.get(short, ("?", "?"))
    dropped = conf == "LOW" and sev not in ("ERROR", "CRITICAL", "HIGH")
    rows.append({"rule": rule, "confidence": conf, "severity": sev, "dropped_by_default": dropped, **s})
print(json.dumps({"score": scores["score"], "rules": rows}, indent=1))
