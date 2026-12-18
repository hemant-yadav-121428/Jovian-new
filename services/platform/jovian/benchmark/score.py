"""Scoring: findings vs ground truth -> recall, precision and (OWASP Benchmark) Youden score."""
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

from jovian.benchmark.truth import OWASP_BENCHMARK_CWES, BenchmarkCase, TruthItem, cwe_numbers
from jovian.scanners.base import FindingData


def _ratio(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


@dataclass
class ItemScore:
    """Scores for a suite with hand-labelled items."""

    found: list[str] = field(default_factory=list)  # vuln items reported
    missed: list[str] = field(default_factory=list)  # vuln items not reported
    true_positives: int = 0  # findings matching a vuln item
    false_positives: list[str] = field(default_factory=list)  # safe items reported (by id)
    unlabelled: list[str] = field(default_factory=list)  # findings matching nothing: label them next
    by_kind: dict[str, dict[str, int]] = field(default_factory=dict)

    def summary(self, *, strict: bool = True) -> dict[str, Any]:
        vulns = len(self.found) + len(self.missed)
        fp = len(self.false_positives)
        return {
            "recall": _ratio(len(self.found), vulns),
            "precision": _ratio(self.true_positives, self.true_positives + fp),
            # Unlabelled findings counted as wrong: the floor until everything is labelled.
            "precision_strict": _ratio(self.true_positives, self.true_positives + fp + len(self.unlabelled))
            if strict else None,
            "found": len(self.found),
            "vulns": vulns,
            "true_positives": self.true_positives,
            "false_positives": fp,
            "unlabelled": len(self.unlabelled),
            "recall_by_kind": {
                k: _ratio(v["found"], v["total"]) for k, v in sorted(self.by_kind.items())
            },
        }


def describe(f: FindingData) -> str:
    loc = f.location or {}
    where = loc.get("path") or loc.get("url") or loc.get("name") or ""
    line = f":{loc['line_start']}" if loc.get("line_start") else ""
    return f"{f.rule_id} @ {where}{line} — {f.title[:80]}"


def score_items(findings: list[FindingData], items: list[TruthItem]) -> ItemScore:
    result = ItemScore()
    hit: set[str] = set()
    for f in findings:
        matched = [i for i in items if i.matches(f)]
        vuln = [i for i in matched if i.label == "vuln"]
        if vuln:
            result.true_positives += 1
            hit.update(i.id for i in vuln)
        elif matched:  # only safe items: a known false positive
            result.false_positives.extend(i.id for i in matched)
        else:
            result.unlabelled.append(describe(f))
    kinds: dict[str, dict[str, int]] = defaultdict(lambda: {"found": 0, "total": 0})
    for i in items:
        if i.label != "vuln":
            continue
        kinds[i.kind]["total"] += 1
        if i.id in hit:
            result.found.append(i.id)
            kinds[i.kind]["found"] += 1
        else:
            result.missed.append(i.id)
    result.by_kind = dict(kinds)
    return result


@dataclass
class CategoryScore:
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0

    @property
    def tpr(self) -> float | None:
        return _ratio(self.tp, self.tp + self.fn)

    @property
    def fpr(self) -> float | None:
        return _ratio(self.fp, self.fp + self.tn)


def score_owasp_benchmark(findings: list[FindingData], cases: dict[str, BenchmarkCase]) -> dict[str, Any]:
    """Official-style scoring: per category, a test case counts as reported if any finding in its file
    carries one of the category's CWEs. Score = average over categories of (TPR - FPR)."""
    reported: set[str] = set()
    by_rule: dict[str, set[tuple[str, bool]]] = defaultdict(set)  # rule -> {(case, real)}
    for f in findings:
        path = str((f.location or {}).get("path") or "")
        name = PurePosixPath(path.replace("\\", "/")).stem
        case = cases.get(name)
        if case and cwe_numbers(f) & OWASP_BENCHMARK_CWES.get(case.category, {case.cwe}):
            reported.add(name)
            for rule in f.extra.get("rules") or [f.rule_id]:
                by_rule[rule].add((name, case.real))
    cats: dict[str, CategoryScore] = defaultdict(CategoryScore)
    for case in cases.values():
        c = cats[case.category]
        hit = case.name in reported
        if case.real:
            c.tp += hit
            c.fn += not hit
        else:
            c.fp += hit
            c.tn += not hit
    per_cat = {
        name: {"tpr": c.tpr, "fpr": c.fpr, "youden": round((c.tpr or 0) - (c.fpr or 0), 4),
               "tp": c.tp, "fn": c.fn, "fp": c.fp, "tn": c.tn}
        for name, c in sorted(cats.items())
    }
    tp = sum(c.tp for c in cats.values())
    fp = sum(c.fp for c in cats.values())
    fn = sum(c.fn for c in cats.values())
    return {
        "score": round(sum(v["youden"] for v in per_cat.values()) / max(1, len(per_cat)), 4),
        "tpr": round(sum(v["tpr"] or 0 for v in per_cat.values()) / max(1, len(per_cat)), 4),
        "fpr": round(sum(v["fpr"] or 0 for v in per_cat.values()) / max(1, len(per_cat)), 4),
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "cases": len(cases),
        "categories": per_cat,
        # Which rules produced the reports, and how often on real vs safe cases: evidence for rule policy.
        "rules": {
            rule: {"tp": sum(real for _, real in hits), "fp": sum(not real for _, real in hits),
                   "precision": _ratio(sum(real for _, real in hits), len(hits))}
            for rule, hits in sorted(by_rule.items(), key=lambda kv: -len(kv[1]))
        },
    }
