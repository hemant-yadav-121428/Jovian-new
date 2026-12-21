"""Run one suite: prepare the target, run the real engine, score it, optionally evaluate AI triage."""
import contextlib
import logging
import os
import re
import shutil
import subprocess  # noqa: S404 — fixed git commands, no shell
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from jovian.benchmark.score import describe, score_items, score_owasp_benchmark
from jovian.benchmark.truth import (
    BENCHMARKS_DIR,
    OWASP_BENCHMARK_CWES,
    Suite,
    cwe_numbers,
    load_owasp_benchmark,
)
from jovian.config import get_settings
from jovian.scanners.base import FindingData, ScanContext, ScanTarget

log = logging.getLogger(__name__)
CACHE_DIR = Path(os.environ.get("JOVIAN_BENCHMARK_CACHE", "/tmp/jovian-benchmarks"))  # noqa: S108
_COMMIT = re.compile(r"^[0-9a-f]{40}$")


class BenchmarkError(RuntimeError):
    pass


# --------------------------------------------------------------------- targets
def prepare_source(suite: Suite) -> Path | None:
    src = suite.source
    if "fixture" in src:
        path = (BENCHMARKS_DIR / src["fixture"]).resolve()
        if not path.is_dir() or BENCHMARKS_DIR.resolve() not in path.parents:
            raise BenchmarkError(f"{suite.name}: fixture folder {src['fixture']} not found under benchmarks/")
        return path
    if "repo" in src:
        commit = str(src.get("commit", ""))
        if not _COMMIT.match(commit):
            raise BenchmarkError(f"{suite.name}: pin the repo to a full 40-character commit (got {commit!r})")
        dest = CACHE_DIR / suite.name
        marker = dest / ".jovian-commit"
        if marker.exists() and marker.read_text().strip() == commit:
            return dest
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir(parents=True)
        for cmd in (["git", "init", "-q"], ["git", "remote", "add", "origin", src["repo"]],
                    ["git", "fetch", "-q", "--depth", "1", "origin", commit], ["git", "checkout", "-q", "FETCH_HEAD"]):
            proc = subprocess.run(cmd, cwd=dest, capture_output=True, text=True, timeout=900)  # noqa: S603
            if proc.returncode:
                raise BenchmarkError(f"{suite.name}: {' '.join(cmd[:2])} failed: {proc.stderr.strip()[:300]}")
        marker.write_text(commit)
        return dest
    return None  # a website (DAST)


@contextlib.contextmanager
def _settings(**overrides: Any):
    s = get_settings()
    old = {k: getattr(s, k) for k in overrides}
    for k, v in overrides.items():
        setattr(s, k, v)
    try:
        yield
    finally:
        for k, v in old.items():
            setattr(s, k, v)


def _context(workspace: Path) -> ScanContext:
    def progress(percent: int, message: str | None) -> None:
        if message:
            log.info("  %3d%% %s", percent, message)

    return ScanContext(scan_id=str(uuid.uuid4()), workspace=workspace, _progress=progress, _is_cancelled=lambda: False)


def benchmark_gateway():
    """The normal AI gateway, minus usage recording (benchmarks have no organization or scan rows)."""
    from jovian.ai.gateway import AIGateway
    from jovian.ai.providers import OpenAICompatibleProvider, RedisCache

    s = get_settings()
    if not s.ai_api_key:
        return None
    return AIGateway(
        provider=OpenAICompatibleProvider(s.ai_base_url, s.ai_api_key, s.ai_timeout_seconds, s.ai_reasoning_effort),
        default_model=s.ai_default_model,
        cache=RedisCache(s.redis_url),
        cache_ttl_seconds=s.ai_cache_ttl_seconds,
        max_concurrency=s.ai_max_concurrency,
        max_retries=s.ai_max_retries,
        record_usage=None,
    )


_COMMENTS = re.compile(r"/\*.*?\*/|<!--.*?-->|\{#.*?#\}|(?<![:\"'\w\\])//[^\n]*", re.S)


def strip_comments(text: str) -> str:
    """Blank out JS/HTML/template comments, keeping line numbers."""
    return _COMMENTS.sub(lambda m: "\n" * m.group().count("\n"), text)


def run_engine(suite: Suite, source: Path | None, gateway=None) -> tuple[list[FindingData], dict[str, Any]]:
    workspace = Path(tempfile.mkdtemp(prefix="jovian-bench-"))
    ctx = _context(workspace)
    target = ScanTarget(project_id="benchmark", repo_url=None, default_branch=None,
                        target_url=suite.source.get("url"), config=dict(suite.config), source_path=source)
    try:
        if suite.engine == "sast":
            from jovian.scanners.sast import SastScanner

            with _settings(sast_ai_triage=False):  # raw engine output; triage is evaluated separately
                result = SastScanner().run(target, ctx)
            return result.findings, result.artifacts
        if suite.engine == "sca":
            from jovian.scanners.trivy_sca import TrivyScanner

            result = TrivyScanner().run(target, ctx)
            return result.findings, result.artifacts
        if suite.engine == "dast":
            url = suite.source["url"]
            host = (urlparse(url).hostname or "").lower()
            lab = {h.strip().lower() for h in get_settings().dast_lab_hosts.split(",") if h.strip()}
            if host not in lab:  # never point a benchmark at a real site
                raise BenchmarkError(f"{suite.name}: {host} is not a lab host (JOVIAN_DAST_LAB_HOSTS)")
            from jovian.dast.scanner import DastScanner

            target = ScanTarget(project_id="benchmark", repo_url=None, default_branch=None, target_url=url,
                                config={**suite.config, "target": url})
            result = DastScanner().run(target, ctx)
            return result.findings, result.artifacts
        if suite.engine == "threat_model":
            if gateway is None:
                raise BenchmarkError(f"{suite.name}: needs an AI key (JOVIAN_AI_API_KEY)")
            from jovian.threat_model.context import collect
            from jovian.threat_model.pipeline import extract_architecture, generate_threats
            from jovian.threat_model.scanner import threat_to_finding

            model = extract_architecture(gateway, collect(source))
            threats, dropped = generate_threats(gateway, model)
            return [threat_to_finding(t, model, 1) for t in threats], {
                "components": len(model.components), "flows": len(model.flows), "threats_dropped": dropped}
        if suite.engine == "logic":
            if gateway is None:
                raise BenchmarkError(f"{suite.name}: needs an AI key (JOVIAN_AI_API_KEY)")
            from jovian.logic_review.pipeline import review_code
            from jovian.logic_review.scanner import flaw_to_finding
            from jovian.threat_model.context import collect

            code = collect(source)
            if suite.source.get("strip_comments"):
                code.files = {path: strip_comments(text) for path, text in code.files.items()}
            flaws, dropped = review_code(gateway, code)
            return [flaw_to_finding(f) for f in flaws], {"files_read": len(code.files), "flaws_dropped": dropped}
        raise BenchmarkError(f"{suite.name}: unknown engine {suite.engine}")
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


# --------------------------------------------------------------------- AI triage
def labelled_findings(suite: Suite, findings: list[FindingData], source: Path | None) -> list[tuple[FindingData, bool]]:
    """(finding, is_real) for every finding the ground truth can judge."""
    out: list[tuple[FindingData, bool]] = []
    if suite.truth_format == "owasp-benchmark":
        cases = load_owasp_benchmark(source / suite.truth_file)
        for f in findings:
            case = cases.get(Path(str(f.location.get("path", ""))).stem)
            if case and cwe_numbers(f) & OWASP_BENCHMARK_CWES.get(case.category, {case.cwe}):
                out.append((f, case.real))
        return out
    for f in findings:
        labels = {i.label for i in suite.items if i.matches(f)}
        if labels:
            out.append((f, "vuln" in labels))
    return out


def _spread(items: list, n: int) -> list:
    """Up to n items spread evenly over the list (deterministic, covers every category in order)."""
    if len(items) <= n:
        return items
    step = len(items) / n
    return [items[int(i * step)] for i in range(n)]


def evaluate_triage(labelled: list[tuple[FindingData, bool]], source: Path, gateway, sample: int) -> dict[str, Any]:
    """Would the AI's verdicts have improved precision without losing real issues?"""
    from jovian.scanners.sast_triage import build_request, parse_verdict, reviewable

    labelled = [(f, r) for f, r in labelled if reviewable(f)]  # same rule as the product: never send secrets
    reals = [f for f, r in labelled if r]
    fakes = [f for f, r in labelled if not r]
    n_fake = min(len(fakes), sample // 2)  # aim for half and half; fill up from the other side if short
    n_real = min(len(reals), sample - n_fake)
    n_fake = min(len(fakes), sample - n_real)
    real, fake = _spread(reals, n_real), _spread(fakes, n_fake)
    counts = {"real_kept": 0, "real_dismissed": 0, "fake_kept": 0, "fake_dismissed": 0, "failed": 0}
    dismissed_real: list[str] = []
    for f, is_real in [(f, True) for f in real] + [(f, False) for f in fake]:
        try:
            verdict = parse_verdict(gateway.complete(build_request(source, f)).content)
        except Exception as e:  # noqa: BLE001 — count and continue
            log.warning("AI triage failed: %s", e)
            verdict = None
        if verdict is None:
            counts["failed"] += 1
            continue
        dismissed = verdict["verdict"] == "false_positive"
        key = ("real_" if is_real else "fake_") + ("dismissed" if dismissed else "kept")
        counts[key] += 1
        if is_real and dismissed:
            dismissed_real.append(describe(f))
    judged_real = counts["real_kept"] + counts["real_dismissed"]
    judged_fake = counts["fake_kept"] + counts["fake_dismissed"]
    before = judged_real / (judged_real + judged_fake) if judged_real + judged_fake else None
    kept = counts["real_kept"] + counts["fake_kept"]
    return {
        **counts,
        "sample": len(real) + len(fake),
        # Share of false positives the AI removed, and of real issues it wrongly dismissed.
        "false_positives_removed": round(counts["fake_dismissed"] / judged_fake, 4) if judged_fake else None,
        "real_issues_lost": round(counts["real_dismissed"] / judged_real, 4) if judged_real else None,
        "precision_in_sample_before": round(before, 4) if before is not None else None,
        "precision_in_sample_after": round(counts["real_kept"] / kept, 4) if kept else None,
        "real_issues_dismissed": dismissed_real[:20],
        "model": get_settings().ai_default_model,
    }


# --------------------------------------------------------------------- suite
def run_suite(suite: Suite, *, ai: bool = False, ai_sample: int = 40) -> dict[str, Any]:
    started = time.monotonic()
    gateway = benchmark_gateway() if (ai or suite.engine in ("threat_model", "logic")) else None
    source = prepare_source(suite)
    findings, artifacts = run_engine(suite, source, gateway)
    result: dict[str, Any] = {
        "suite": suite.name,
        "engine": suite.engine,
        "findings": len(findings),
        "seconds": round(time.monotonic() - started, 1),
    }
    if suite.truth_format == "owasp-benchmark":
        result["scores"] = score_owasp_benchmark(findings, load_owasp_benchmark(source / suite.truth_file))
    else:
        s = score_items(findings, suite.items)
        result["scores"] = s.summary(strict=suite.count_unlabelled)
        result["missed"] = s.missed
        result["false_positives"] = sorted(set(s.false_positives))
        if suite.count_unlabelled:  # otherwise they are expected (e.g. more advisories for old packages)
            result["unlabelled"] = s.unlabelled[:50]
    if ai and suite.engine == "sast":
        if gateway is None:
            result["ai_triage"] = {"status": "skipped", "reason": "no AI key"}
        else:
            result["ai_triage"] = evaluate_triage(labelled_findings(suite, findings, source), source, gateway,
                                                  ai_sample)
    result["artifacts"] = {k: v for k, v in artifacts.items() if isinstance(v, (int, float, str))}
    return result
