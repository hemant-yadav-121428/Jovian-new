"""SAST engine: OpenGrep security rules + gitleaks secrets, with optional AI triage.

Noise control:
- Only rules with ``metadata.category == "security"``.
- Low-confidence matches below ERROR severity ("audit" noise) are dropped unless
  ``config.include_low_confidence`` or the rule is in LOW_CONFIDENCE_KEEP (proven precise by the
  accuracy benchmark). Low-confidence ERRORs are kept: upstream confidence labels miss real issues
  (e.g. pickle.loads(request.data) is tagged LOW).
- Jovian's own rules (jovian/scanners/rules, each with an `opengrep test` file) run alongside.
- All rules flagging the same line become ONE finding listing every rule and CWE; the CWE
  shown is the one most rules agree on (upstream CWE tags are inconsistent).
- Identity = file + the flagged source line, so it is stable when code moves or rules change.
- Vendored/dependency folders are always skipped; test folders by default.

Secrets: the secret value is never stored. Findings carry a redacted preview and a
hash of the secret (so the same leaked secret is recognised across scans).
"""
import hashlib
import json
import logging
import re
from collections import Counter
from pathlib import Path
from typing import Any

from jovian.config import get_settings
from jovian.models.enums import Engine, Severity
from jovian.scanners.base import FindingData, ScanContext, ScanResult, ScanTarget
from jovian.scanners.process import run_tool

log = logging.getLogger(__name__)

ALWAYS_EXCLUDE = [
    "node_modules", "bower_components", "vendor", "third_party", "dist", "build", "target",
    ".venv", "venv", "site-packages", "__pycache__", "*.min.js", "*.bundle.js", "*.map",
]
TEST_EXCLUDE = ["test", "tests", "__tests__", "spec", "specs", "testdata", "fixtures", "*_test.go", "*.test.js",
                "*.spec.js", "*.test.ts", "*.spec.ts", "test_*.py", "*_test.py"]

_SEVERITY = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM, "INFO": Severity.LOW,
             "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
_RANK = {s: i for i, s in enumerate(Severity)}
_CWE_ID = re.compile(r"CWE-\d+")
# Low-confidence rules kept anyway because the accuracy benchmark proved them precise (rule: real hits,
# false alarms on the OWASP Benchmark; see tools/rule_evidence.py). Real-app noise from them (e.g. Random
# used for non-security purposes) is what AI triage is for. Everything else LOW stays filtered: e.g.
# java...jdbc-sqli scored 97 real / 81 false and only adds noise next to the taint-tracked SQL rule.
LOW_CONFIDENCE_KEEP = {
    "java.lang.security.audit.crypto.weak-random",  # 218 / 0
    "java.lang.security.audit.cookie-missing-secure-flag",  # 36 / 0
}
# Findings about hard-coded secrets: their source line holds the secret, so it is masked and never sent to AI.
CREDENTIAL_CWES = {"CWE-798", "CWE-259", "CWE-321"}
_QUOTED = re.compile(r"""(["'`])([^"'`\n]{0,4})[^"'`\n]*\1""")


def _hashed(line: str) -> str:
    return "sha256:" + hashlib.sha256(line.encode()).hexdigest()


def _mask_literals(text: str) -> str:
    """Keep the first 4 characters of each quoted value: 'session_cookie_secret' -> 'sess…[redacted]'."""
    return _QUOTED.sub(lambda m: f"{m.group(1)}{m.group(2)}…[redacted]{m.group(1)}", text or "")


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in (value if isinstance(value, list) else [value])]


def _severity(result: dict) -> Severity:
    extra, meta = result.get("extra", {}), result.get("extra", {}).get("metadata", {}) or {}
    sev = _SEVERITY.get(str(extra.get("severity", "WARNING")).upper(), Severity.MEDIUM)
    if sev == Severity.HIGH and all(
        str(meta.get(k, "")).upper() == "HIGH" for k in ("impact", "likelihood", "confidence")
    ):
        return Severity.CRITICAL
    return sev


def _clean_rule_id(check_id: str) -> str:
    """OpenGrep prefixes rule ids with the rules folder path (opt.sast-rules.python...): strip it."""
    settings = get_settings()
    own = settings.sast_own_rules_dir.strip("/").replace("/", ".") + "."
    if check_id.startswith(own):  # own rules: "<folder>.<sub-folder>.jovian.js.x" -> "jovian.js.x"
        rest = check_id[len(own):]
        return rest[rest.find("jovian."):] if "jovian." in rest else rest
    prefix = settings.sast_rules_dir.strip("/").replace("/", ".") + "."
    return check_id[len(prefix):] if check_id.startswith(prefix) else check_id


def _relative(path: str, root: Path) -> str:
    try:
        return Path(path).resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return Path(path).as_posix().lstrip("/")


def _source_line(root: Path, rel_path: str, line: int, cache: dict[str, list[str]]) -> str | None:
    if rel_path not in cache:
        try:
            cache[rel_path] = (root / rel_path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[rel_path] = []
    lines = cache[rel_path]
    return lines[line - 1].strip() if 0 < line <= len(lines) else None


def parse_opengrep_report(
    report: dict, source_root: Path, *, include_low_confidence: bool = False
) -> list[FindingData]:
    """OpenGrep JSON -> grouped findings (unit-tested on fixtures)."""
    groups: dict[tuple, list[dict]] = {}
    file_cache: dict[str, list[str]] = {}
    for r in report.get("results") or []:
        r = {**r, "check_id": _clean_rule_id(str(r.get("check_id", "")))}
        meta = r.get("extra", {}).get("metadata", {}) or {}
        if str(meta.get("category", "")).lower() != "security":
            continue
        low_confidence = str(meta.get("confidence", "")).upper() == "LOW"
        if (low_confidence and not include_low_confidence and r["check_id"] not in LOW_CONFIDENCE_KEEP
                and _severity(r) not in (Severity.HIGH, Severity.CRITICAL)):
            continue
        key = (_relative(r.get("path", ""), source_root), r["start"]["line"])
        groups.setdefault(key, []).append(r)

    findings = []
    for (path, line), results in groups.items():
        votes = Counter(
            m.group(0)
            for r in results
            for c in _as_list((r["extra"].get("metadata") or {}).get("cwe"))
            if (m := _CWE_ID.search(c))
        )
        # Representative: most severe, then taint-tracked (has a dataflow trace), then highest confidence.
        def strength(r: dict) -> tuple:
            meta = r["extra"].get("metadata", {}) or {}
            return (_RANK[_severity(r)], bool(r["extra"].get("dataflow_trace")),
                    {"HIGH": 2, "MEDIUM": 1}.get(str(meta.get("confidence", "")).upper(), 0))

        best = max(results, key=strength)
        meta = best["extra"].get("metadata", {}) or {}
        best_cwes = [m.group(0) for c in _as_list(meta.get("cwe")) if (m := _CWE_ID.search(c))]
        top = max(votes.values()) if votes else 0
        # Most-agreed CWE; ties go to the representative rule's CWE.
        weakness = next((c for c in best_cwes if votes[c] == top), None) or (
            votes.most_common(1)[0][0] if votes else best["check_id"]
        )
        message = " ".join(str(best["extra"].get("message", "")).split())
        first_sentence = re.split(r"(?<=[.!?])\s", message, maxsplit=1)[0]
        snippet = str(best["extra"].get("lines") or "").strip()
        # Fingerprint on the flagged source line itself, not on whichever rule's span won,
        # so the identity doesn't change when a different rule becomes the representative.
        identity_line = _source_line(source_root, path, line, file_cache) or snippet
        all_cwe = sorted({c for r in results for c in _as_list((r["extra"].get("metadata") or {}).get("cwe"))})
        credential = bool({m.group(0) for c in all_cwe if (m := _CWE_ID.search(c))} & CREDENTIAL_CWES)
        all_owasp = sorted({o for r in results for o in _as_list((r["extra"].get("metadata") or {}).get("owasp"))})
        findings.append(
            FindingData(
                rule_id=weakness,
                identity_key="sast.code",  # identity comes from path + source line (snippet)
                title=(first_sentence or best["check_id"])[:500],
                severity=max((_severity(r) for r in results), key=lambda s: _RANK[s]),
                description=message or None,
                cwe=all_cwe,
                owasp=all_owasp,
                location={
                    "kind": "file",
                    "path": path,
                    "line_start": line,
                    "line_end": best["end"]["line"],
                    "column": best["start"].get("col"),
                },
                # Hard-coded credentials: never store the value (as gitleaks findings don't).
                evidence=(_mask_literals(snippet) if credential else snippet)[:2000] or None,
                snippet=(_hashed(identity_line) if credential and identity_line else identity_line[:500] or None),
                remediation=meta.get("fix") or None,
                extra={
                    "rules": sorted({r["check_id"] for r in results}),
                    "primary_rule": best["check_id"],
                    "confidence": meta.get("confidence"),
                    "likelihood": meta.get("likelihood"),
                    "impact": meta.get("impact"),
                    "references": _as_list(meta.get("references"))[:10],
                    "taint_tracked": bool(best["extra"].get("dataflow_trace")),
                },
            )
        )
    return findings


def _redact(secret: str) -> str:
    return (secret[:4] + "…[redacted]") if len(secret) > 8 else "[redacted]"


def parse_gitleaks_report(entries: list[dict], source_root: Path) -> list[FindingData]:
    """gitleaks JSON -> findings. The secret itself never leaves this function.

    One finding per secret occurrence: when several gitleaks rules match the same secret
    on the same line (e.g. github-pat and generic-api-key), the specific rule wins.
    """
    findings = []
    entries = list(entries or [])
    specific_lines = {
        (str(e.get("File", "")), e.get("StartLine"))
        for e in entries
        if not str(e.get("RuleID", "")).startswith("generic")
    }
    seen: set[tuple] = set()
    for e in entries:
        where = (str(e.get("File", "")), e.get("StartLine"))
        if str(e.get("RuleID", "")).startswith("generic") and where in specific_lines:
            continue  # a specific rule (e.g. github-pat) already covers this line
        occurrence = (*where, str(e.get("Secret") or ""))
        if occurrence in seen:
            continue
        seen.add(occurrence)
        secret = str(e.get("Secret") or "")
        match = str(e.get("Match") or "")
        preview = match.replace(secret, _redact(secret)) if secret else match
        digest = hashlib.sha256(secret.encode()).hexdigest() if secret else None
        rule = str(e.get("RuleID") or "generic")
        findings.append(
            FindingData(
                rule_id=f"secret.{rule}",
                title=f"Hardcoded secret: {e.get('Description') or rule}"[:500],
                severity=Severity.HIGH,
                cwe=["CWE-798: Use of Hard-coded Credentials"],
                owasp=["A07:2021 - Identification and Authentication Failures"],
                location={
                    "kind": "file",
                    "path": _relative(str(e.get("File", "")), source_root),
                    "line_start": e.get("StartLine"),
                    "line_end": e.get("EndLine"),
                    "column": e.get("StartColumn"),
                },
                evidence=preview[:300] or None,
                # Identity = which secret, not where: moving the line doesn't make it "new".
                snippet=f"secret-sha256:{digest}" if digest else None,
                remediation="Revoke and rotate this credential now, remove it from the code (and git history), "
                            "and load it from environment variables or a secret manager.",
                extra={"secret_type": rule, "entropy": e.get("Entropy"), "tags": e.get("Tags") or []},
            )
        )
    return findings


class SastScanner:
    engine = Engine.SAST
    needs_source = True

    def run(self, target: ScanTarget, ctx: ScanContext) -> ScanResult:
        settings = get_settings()
        source = target.source_path
        if source is None:
            raise RuntimeError("No source code to scan")
        cfg = target.config
        excludes = ALWAYS_EXCLUDE + ([] if cfg.get("include_tests") else TEST_EXCLUDE)

        ctx.progress(10, "Scanning code with security rules")
        og_out = ctx.workspace / "opengrep.json"
        cmd = [
            settings.opengrep_path, "scan", "--config", settings.sast_rules_dir,
            *(["--config", settings.sast_own_rules_dir] if Path(settings.sast_own_rules_dir).is_dir() else []),
            "--json", "--output", str(og_out), "--quiet",
            "--timeout", str(settings.sast_rule_timeout_seconds),
            "--max-target-bytes", str(settings.sast_max_target_kb * 1024),
            "--exclude-minified-files",
        ]
        for pattern in excludes:
            cmd += ["--exclude", pattern]
        # Exit 0 = no findings, 1 = findings; anything else is a real error.
        run_tool([*cmd, str(source)], ctx, timeout=settings.sast_timeout_seconds, ok_codes=(0, 1), name="OpenGrep")
        report = json.loads(og_out.read_text(encoding="utf-8"))
        findings = parse_opengrep_report(
            report, source, include_low_confidence=bool(cfg.get("include_low_confidence"))
        )
        raw_matches = len(report.get("results") or [])

        ctx.progress(55, f"{len(findings)} code issues; scanning for hardcoded secrets")
        gl_out = ctx.workspace / "gitleaks.json"
        run_tool(
            [settings.gitleaks_path, "dir", str(source), "--report-format", "json", "--report-path", str(gl_out),
             "--no-banner", "--exit-code", "0", "--log-level", "error"],
            ctx, timeout=settings.sast_timeout_seconds, name="gitleaks",
        )
        secrets = parse_gitleaks_report(json.loads(gl_out.read_text(encoding="utf-8") or "[]"), source)
        gl_out.unlink(missing_ok=True)  # contains raw secrets: delete immediately
        # gitleaks owns secrets (redacted, stable identity): drop rule findings on the same lines.
        secret_lines = {(s.location["path"], s.location["line_start"]) for s in secrets}
        findings = [f for f in findings if (f.location["path"], f.location["line_start"]) not in secret_lines]

        artifacts: dict[str, Any] = {
            "engine": "opengrep+gitleaks",
            "rules": (Path(settings.sast_rules_dir) / "SOURCE.txt").read_text().splitlines()[0]
            if (Path(settings.sast_rules_dir) / "SOURCE.txt").exists() else None,
            "raw_rule_matches": raw_matches,
            "code_findings": len(findings),
            "secret_findings": len(secrets),
            "files_scanned": len((report.get("paths") or {}).get("scanned") or []),
            "rule_errors": len(report.get("errors") or []),
            "excluded": excludes,
        }

        ctx.progress(70, "AI review of the most severe code findings")
        from jovian.scanners.sast_triage import triage_findings

        artifacts["ai_triage"] = triage_findings(
            findings, source, scan_id=ctx.scan_id, check_cancelled=ctx.check_cancelled
        )
        ctx.progress(95, "Saving results")
        return ScanResult(findings=findings + secrets, artifacts=artifacts)


def sast_available() -> bool:
    from shutil import which

    s = get_settings()
    return which(s.opengrep_path) is not None and which(s.gitleaks_path) is not None and Path(s.sast_rules_dir).is_dir()
