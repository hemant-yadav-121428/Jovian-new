"""Command line: ``python -m jovian.benchmark run [suite ...] [--ai] [--compare]``.

Examples (inside the platform container):
  python -m jovian.benchmark list
  python -m jovian.benchmark run                         # every suite that needs no lab and no AI
  python -m jovian.benchmark run nodegoat-sast --ai      # also check AI triage verdicts
  python -m jovian.benchmark run --all --compare         # fail if a score dropped vs benchmarks/baseline.json
  python -m jovian.benchmark run --all --update-baseline
"""
import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

from jovian.benchmark.runner import BenchmarkError, run_suite
from jovian.benchmark.truth import BENCHMARKS_DIR, load_suites

BASELINE = BENCHMARKS_DIR / "baseline.json"
# The headline number per suite type; regressions are judged on these.
HEADLINE = ("score", "recall", "precision")


def _pct(v: Any) -> str:
    return "—" if v is None else f"{v * 100:.1f}%"


def report_markdown(results: list[dict[str, Any]], diffs: list[str]) -> str:
    out = ["# Jovian accuracy benchmark", "",
           "| Suite | Engine | Findings | Score | Recall | Precision | Strict precision |",
           "|---|---|---|---|---|---|---|"]
    for r in results:
        if "error" in r:
            out.append(f"| {r['suite']} | {r.get('engine', '')} | error | | | | |")
            continue
        s = r["scores"]
        out.append(f"| {r['suite']} | {r['engine']} | {r['findings']} | {_pct(s.get('score'))} "
                   f"| {_pct(s.get('recall'))} | {_pct(s.get('precision'))} | {_pct(s.get('precision_strict'))} |")
    for r in results:
        out += ["", f"## {r['suite']}"]
        if "error" in r:
            out.append(f"Error: {r['error']}")
            continue
        s = r["scores"]
        if "categories" in s:
            out += ["", "| Category | TPR | FPR | Youden | TP | FN | FP | TN |", "|---|---|---|---|---|---|---|---|"]
            for name, c in s["categories"].items():
                out.append(f"| {name} | {_pct(c['tpr'])} | {_pct(c['fpr'])} | {_pct(c['youden'])} "
                           f"| {c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} |")
        else:
            out.append(f"Found {s['found']} of {s['vulns']} known issues; {s['false_positives']} known false positives "
                       f"reported; {s['unlabelled']} findings not labelled yet.")
            if s.get("recall_by_kind"):
                out.append("Recall by kind: " + ", ".join(f"{k} {_pct(v)}" for k, v in s["recall_by_kind"].items()))
            for title, key in (("Missed", "missed"), ("Known false positives reported", "false_positives"),
                               ("Not labelled yet", "unlabelled")):
                if r.get(key):
                    out += ["", f"**{title}:**"] + [f"- {x}" for x in r[key]]
        if t := r.get("ai_triage"):
            if t.get("status") == "skipped":
                out += ["", f"AI triage: skipped ({t['reason']})."]
            else:
                out += ["", f"**AI triage** ({t['model']}, {t['sample']} findings): removed "
                        f"{_pct(t['false_positives_removed'])} of false positives, wrongly dismissed "
                        f"{_pct(t['real_issues_lost'])} of real issues; precision in sample "
                        f"{_pct(t['precision_in_sample_before'])} → {_pct(t['precision_in_sample_after'])}."]
                out += [f"- dismissed real issue: {x}" for x in t["real_issues_dismissed"]]
    if diffs:
        out += ["", "## Compared with baseline", *[f"- {d}" for d in diffs]]
    return "\n".join(out) + "\n"


def compare(results: list[dict[str, Any]], baseline: dict[str, Any], tolerance: float) -> tuple[list[str], bool]:
    lines, failed = [], False
    for r in results:
        base = baseline.get(r["suite"])
        if not base or "scores" not in r:
            continue
        for key in HEADLINE:
            new, old = r["scores"].get(key), base.get(key)
            if new is None or old is None:
                continue
            delta = new - old
            if abs(delta) < 0.0005:
                continue
            worse = delta < -tolerance
            failed |= worse
            lines.append(f"{'REGRESSION' if worse else 'change'}: {r['suite']} {key} {_pct(old)} → {_pct(new)}")
    return lines, failed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m jovian.benchmark", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="list suites")
    run = sub.add_parser("run", help="run suites")
    run.add_argument("suites", nargs="*", help="suite names (default: all that need no lab and no AI)")
    run.add_argument("--all", action="store_true", help="include lab (DAST) and AI suites")
    run.add_argument("--ai", action="store_true", help="also evaluate AI triage on SAST suites")
    run.add_argument("--ai-sample", type=int, default=40, help="findings per SAST suite sent to the AI (default 40)")
    run.add_argument("--out", type=Path, default=Path("/tmp/jovian-benchmark-report"), help="report folder")  # noqa: S108
    run.add_argument("--compare", action="store_true", help="exit 1 if a headline score dropped vs the baseline")
    run.add_argument("--tolerance", type=float, default=0.02, help="allowed drop before failing (default 0.02)")
    run.add_argument("--update-baseline", action="store_true", help="write these scores to benchmarks/baseline.json")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")

    suites = load_suites()
    if args.cmd == "list":
        for s in suites.values():
            flags = ", ".join(f for f, on in (("lab", s.lab_only), ("AI", s.needs_ai)) if on)
            print(f"{s.name:28} {s.engine:13} {flags:8} {s.description}")
        return 0

    unknown = [n for n in args.suites if n not in suites]
    if unknown:
        parser.error(f"unknown suites: {', '.join(unknown)}")
    chosen = [suites[n] for n in args.suites] if args.suites else [
        s for s in suites.values() if args.all or not (s.lab_only or s.needs_ai)]

    results = []
    for suite in chosen:
        logging.info("== %s (%s)", suite.name, suite.engine)
        try:
            results.append(run_suite(suite, ai=args.ai, ai_sample=args.ai_sample))
        except BenchmarkError as e:
            results.append({"suite": suite.name, "engine": suite.engine, "error": str(e)})
        except Exception as e:  # noqa: BLE001 — one broken suite must not lose the others' results
            logging.exception("suite %s failed", suite.name)
            results.append({"suite": suite.name, "engine": suite.engine, "error": f"{type(e).__name__}: {e}"})

    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    diffs, regressed = compare(results, baseline, args.tolerance)
    report = report_markdown(results, diffs)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.md").write_text(report, encoding="utf-8")
    (args.out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(report)

    if args.update_baseline:
        for r in results:
            if "scores" in r:
                baseline[r["suite"]] = {k: r["scores"].get(k) for k in HEADLINE if r["scores"].get(k) is not None}
        BASELINE.write_text(json.dumps(dict(sorted(baseline.items())), indent=2) + "\n", encoding="utf-8")
        print(f"Baseline updated: {BASELINE}")
    errors = [r for r in results if "error" in r]
    return 1 if errors or (args.compare and regressed) else 0


if __name__ == "__main__":
    sys.exit(main())
