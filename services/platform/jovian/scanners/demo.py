"""Built-in demo scanner: deterministic fake findings to exercise the whole pipeline.

Config:
  findings: list of rule ids to report (default: three sample rules)
  step_seconds: pause between progress steps (default 0)
  fail: if true, raise an error mid-scan
"""
import time

from jovian.models.enums import Engine, Severity
from jovian.scanners.base import FindingData, ScanContext, ScanResult, ScanTarget

SAMPLES: dict[str, FindingData] = {
    "demo.sql-injection": FindingData(
        rule_id="demo.sql-injection",
        title="SQL query built from user input",
        severity=Severity.HIGH,
        cwe=["CWE-89"],
        owasp=["A03:2021"],
        location={"kind": "file", "path": "app/users.py", "line_start": 42, "line_end": 42},
        snippet='cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
        description="User-controlled data is concatenated into a SQL statement.",
        remediation="Use parameterized queries.",
    ),
    "demo.hardcoded-secret": FindingData(
        rule_id="demo.hardcoded-secret",
        title="Hardcoded API key",
        severity=Severity.MEDIUM,
        cwe=["CWE-798"],
        owasp=["A07:2021"],
        location={"kind": "file", "path": "config/settings.py", "line_start": 7, "line_end": 7},
        snippet='API_KEY = "sk-demo-not-a-real-key"',
        remediation="Load secrets from the environment or a secret manager.",
    ),
    "demo.vulnerable-package": FindingData(
        rule_id="demo.CVE-2099-0001",
        title="Vulnerable dependency: examplelib",
        severity=Severity.CRITICAL,
        cvss=9.8,
        location={"kind": "package", "ecosystem": "pypi", "name": "examplelib", "version": "1.0.0"},
        remediation="Upgrade examplelib to 1.0.1 or later.",
    ),
}


class DemoScanner:
    engine = Engine.DEMO
    needs_source = False

    def run(self, target: ScanTarget, ctx: ScanContext) -> ScanResult:
        cfg = target.config
        wanted = cfg.get("findings", list(SAMPLES))
        pause = float(cfg.get("step_seconds", 0))

        ctx.progress(10, "Preparing workspace")
        (ctx.workspace / "marker.txt").write_text("demo")
        findings: list[FindingData] = []
        for i, key in enumerate(wanted, start=1):
            ctx.check_cancelled()
            if pause:
                time.sleep(pause)
            if cfg.get("fail") and i == 2:
                raise RuntimeError("demo scanner failure requested")
            if key in SAMPLES:
                findings.append(SAMPLES[key])
            ctx.progress(10 + int(80 * i / max(len(wanted), 1)), f"Checked rule {i}/{len(wanted)}")
        ctx.progress(95, "Collecting results")
        return ScanResult(findings=findings, artifacts={"rules_checked": len(wanted)})
