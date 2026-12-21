"""Suites and ground truth: loading and matching findings against known answers."""
import csv
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from jovian.scanners.base import FindingData

BENCHMARKS_DIR = Path(__file__).resolve().parents[2] / "benchmarks"
LINE_TOLERANCE = 3  # rules often point a line or two away from where a person would
_CWE_NUM = re.compile(r"CWE-(\d+)", re.IGNORECASE)


@dataclass
class TruthItem:
    id: str
    label: str  # "vuln" = must be found; "safe" = a false-positive trap that must not be reported
    kind: str = "pattern"  # pattern | logic | config | secret | dependency | threat | web
    note: str = ""
    # code (SAST): where the issue is
    path: str | None = None
    lines: tuple[int, int] | None = None
    cwe: set[int] = field(default_factory=set)
    # code: other acceptable places for the same flaw (a missing check can be reported at the route or handler)
    where: list["TruthItem"] = field(default_factory=list)
    # dependencies (SCA)
    package: str | None = None
    vuln_id: str | None = None
    # threats: any of these threat types, or a title matching this regex
    threat_types: set[str] = field(default_factory=set)
    title: str | None = None
    # web (DAST): URL path regex and/or rule id regex
    url: str | None = None
    rule: str | None = None

    def matches(self, f: FindingData) -> bool:
        loc = f.location or {}
        if self.where:
            return any(place.matches(f) for place in self.where)
        if self.package or self.vuln_id:
            if self.package and str(loc.get("name", "")).lower() != self.package.lower():
                return False
            ids = {f.rule_id.upper(), *(str(a).upper() for a in f.extra.get("aliases", []))}
            return not self.vuln_id or self.vuln_id.upper() in ids
        if self.threat_types or (self.title and self.kind == "threat"):
            if f.extra.get("threat_type") in self.threat_types:
                return True
            return bool(self.title and re.search(self.title, f"{f.title} {f.description or ''}", re.IGNORECASE))
        if self.url or self.rule:
            if self.rule and not re.search(self.rule, f.rule_id, re.IGNORECASE):
                return False
            if self.url and not re.search(self.url, str(loc.get("url") or loc.get("path") or ""), re.IGNORECASE):
                return False
            return self._cwe_ok(f)
        if self.path:
            if loc.get("kind") != "file" or _norm(loc.get("path")) != _norm(self.path):
                return False
            if self.lines and loc.get("line_start"):
                start = int(loc["line_start"])
                end = int(loc.get("line_end") or start)
                lo, hi = self.lines
                if end < lo - LINE_TOLERANCE or start > hi + LINE_TOLERANCE:
                    return False
            return self._cwe_ok(f)
        return False

    def _cwe_ok(self, f: FindingData) -> bool:
        return not self.cwe or bool(self.cwe & cwe_numbers(f))


@dataclass
class Suite:
    name: str
    engine: str
    description: str
    source: dict[str, Any]
    config: dict[str, Any]
    truth_format: str  # "items" | "owasp-benchmark"
    items: list[TruthItem]
    truth_file: str | None = None
    lab_only: bool = False  # needs local lab containers (not run in CI)
    needs_ai: bool = False
    # False where unlabelled findings are expected to be real (e.g. old pinned packages have many advisories):
    # then only the labelled traps judge precision and no "strict" precision is reported.
    count_unlabelled: bool = True


def cwe_numbers(f: FindingData) -> set[int]:
    return {int(m) for c in f.cwe for m in _CWE_NUM.findall(str(c))}


def _norm(path: Any) -> str:
    return str(path or "").replace("\\", "/").lstrip("./")


def _item(raw: dict[str, Any]) -> TruthItem:
    lines = raw.get("lines")
    if isinstance(lines, int):
        lines = (lines, lines)
    return TruthItem(
        id=str(raw["id"]),
        label=raw.get("label", "vuln"),
        kind=raw.get("kind", "pattern"),
        note=raw.get("note", ""),
        path=raw.get("path"),
        lines=tuple(lines) if lines else None,
        cwe={int(c) for c in raw.get("cwe", [])},
        where=[_item({"id": raw["id"], "cwe": raw.get("cwe", []), **w}) for w in raw.get("where", [])],
        package=raw.get("package"),
        vuln_id=raw.get("vuln_id"),
        threat_types=set(raw.get("threat_types", [])),
        title=raw.get("title"),
        url=raw.get("url"),
        rule=raw.get("rule"),
    )


def load_suite(path: Path) -> Suite:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    truth = raw.get("truth", {})
    items = [_item(i) for i in truth.get("items", [])]
    ids = [i.id for i in items]
    if len(ids) != len(set(ids)):
        raise ValueError(f"{path.name}: duplicate truth ids")
    for i in items:
        if i.label not in ("vuln", "safe"):
            raise ValueError(f"{path.name}: {i.id} has label {i.label!r} (use vuln or safe)")
    return Suite(
        name=raw["name"],
        engine=raw["engine"],
        description=raw.get("description", ""),
        source=raw["source"],
        config=raw.get("config", {}),
        truth_format=truth.get("format", "items"),
        items=items,
        truth_file=truth.get("file"),
        lab_only=bool(raw.get("lab_only")),
        needs_ai=bool(raw.get("needs_ai")),
        count_unlabelled=bool(raw.get("count_unlabelled", True)),
    )


def load_suites() -> dict[str, Suite]:
    return {s.name: s for s in (load_suite(p) for p in sorted((BENCHMARKS_DIR / "suites").glob("*.yaml")))}


# --------------------------------------------------------------------- OWASP Benchmark
# Category -> CWEs that count as a correct report. The Benchmark lists one CWE per category; tools
# legitimately report close relatives (e.g. CWE-77 for command injection), as the official scorecards allow.
OWASP_BENCHMARK_CWES: dict[str, set[int]] = {
    "cmdi": {78, 77},
    "crypto": {327, 326},
    "hash": {328, 327, 916},
    "ldapi": {90},
    "pathtraver": {22, 23, 36, 73},
    "securecookie": {614, 1004, 315},
    "sqli": {89, 564},
    "trustbound": {501},
    "weakrand": {330, 338},
    "xpathi": {643},
    "xss": {79, 80},
}


@dataclass
class BenchmarkCase:
    name: str  # e.g. BenchmarkTest00001
    category: str
    real: bool
    cwe: int


def load_owasp_benchmark(csv_path: Path) -> dict[str, BenchmarkCase]:
    cases: dict[str, BenchmarkCase] = {}
    with csv_path.open(encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].startswith("#"):
                continue
            name, category, real, cwe = (c.strip() for c in row[:4])
            cases[name] = BenchmarkCase(name, category, real.lower() == "true", int(cwe))
    return cases
