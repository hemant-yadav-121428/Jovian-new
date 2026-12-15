"""SCA engine: Trivy filesystem scan of every lockfile/manifest in the source tree.

Produces one finding per (vulnerability, package, manifest), a CycloneDX SBOM, and
enriches CVEs with EPSS exploit probability and CISA KEV status.
"""
import json
import logging
import os
import subprocess
import time
from pathlib import Path
from typing import Any

from jovian.config import get_settings
from jovian.intel import enrich_findings
from jovian.models.enums import Engine, Severity
from jovian.scanners.base import FindingData, ScanContext, ScanResult, ScanTarget

log = logging.getLogger(__name__)

SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    # Unknown severity is not "safe": treat it as medium until rated.
    "UNKNOWN": Severity.MEDIUM,
}
_CVSS_SOURCES = ("nvd", "ghsa", "redhat")
MAX_SBOM_BYTES = 20 * 1024 * 1024


class TrivyError(RuntimeError):
    pass


def _cvss(vuln: dict) -> float | None:
    cvss = vuln.get("CVSS") or {}
    for source in (*_CVSS_SOURCES, *cvss.keys()):
        entry = cvss.get(source) or {}
        score = entry.get("V40Score") or entry.get("V3Score") or entry.get("V2Score")
        if score:
            return float(score)
    return None


def parse_trivy_report(report: dict) -> list[FindingData]:
    """Turn Trivy's JSON report into findings (pure function: unit-tested on fixtures).

    One finding per (vulnerability, package, manifest). A lockfile can install several
    versions of the same package; those are merged and every version is listed.
    """
    merged: dict[tuple[str, str, str], FindingData] = {}
    for result in report.get("Results") or []:
        manifest = result.get("Target", "")
        ecosystem = result.get("Type", "")
        for v in result.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID") or "UNKNOWN"
            pkg = v.get("PkgName") or "unknown"
            installed = v.get("InstalledVersion") or ""
            fixed = v.get("FixedVersion") or ""
            key = (vid, pkg, manifest)
            if key in merged:
                existing = merged[key]
                versions = existing.extra["installed_versions"]
                if installed and installed not in versions:
                    versions.append(installed)
                    existing.location["version"] = ", ".join(versions)
                continue
            title = f"{vid} in {pkg} {installed}".strip()
            if v.get("Title"):
                title += f": {v['Title']}"
            remediation = (
                f"Upgrade {pkg} from {installed} to {fixed}."
                if fixed
                else "No fixed version is available yet. "
                "Consider a mitigation, a patched fork or an alternative package."
            )
            merged[key] = FindingData(
                rule_id=vid,
                title=title[:500],
                severity=SEVERITY.get(str(v.get("Severity", "UNKNOWN")).upper(), Severity.MEDIUM),
                description=v.get("Description"),
                cvss=_cvss(v),
                cwe=list(v.get("CweIDs") or []),
                location={
                    "kind": "package",
                    "ecosystem": ecosystem,
                    "name": pkg,
                    "version": installed,
                    "manifest": manifest,
                },
                remediation=remediation,
                extra={
                    "fixed_version": fixed or None,
                    "installed_versions": [installed] if installed else [],
                    "purl": (v.get("PkgIdentifier") or {}).get("PURL"),
                    "primary_url": v.get("PrimaryURL"),
                    "references": (v.get("References") or [])[:10],
                    "published": v.get("PublishedDate"),
                    "severity_source": v.get("SeveritySource"),
                    "status": v.get("Status"),
                    "trivy_severity": v.get("Severity"),
                },
            )
    return list(merged.values())


class TrivyScanner:
    engine = Engine.SCA
    needs_source = True

    def _run(self, args: list[str], ctx: ScanContext) -> None:
        settings = get_settings()
        cmd = [
            settings.trivy_path, "fs", "--quiet", "--cache-dir", settings.trivy_cache_dir,
            "--timeout", f"{settings.trivy_timeout_seconds}s", *args,
        ]
        env = {**os.environ, "TRIVY_NO_PROGRESS": "true"}
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)  # noqa: S603
        deadline = time.monotonic() + settings.trivy_timeout_seconds + 60
        try:
            while proc.poll() is None:
                if time.monotonic() > deadline:
                    raise TrivyError("Trivy timed out")
                ctx.check_cancelled()
                time.sleep(1)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        _, stderr = proc.communicate()
        if proc.returncode != 0:
            lines = [ln for ln in (stderr or "").strip().splitlines() if ln.strip()]
            raise TrivyError(f"Trivy failed (exit {proc.returncode}): {lines[-1] if lines else 'no output'}")

    def run(self, target: ScanTarget, ctx: ScanContext) -> ScanResult:
        source = target.source_path
        if source is None:
            raise TrivyError("No source code to scan")
        report_path = ctx.workspace / "trivy.json"
        sbom_path = ctx.workspace / "sbom.cdx.json"

        first_run = not any(Path(get_settings().trivy_cache_dir).glob("db/*"))
        ctx.progress(10, "Downloading vulnerability database (first run only), then scanning"
                     if first_run else "Scanning dependencies")
        self._run(["--scanners", "vuln", "--format", "json", "--output", str(report_path), str(source)], ctx)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        findings = parse_trivy_report(report)
        manifests = sorted({r.get("Target", "") for r in report.get("Results") or []})

        packages = {(f.location["manifest"], f.location["name"]) for f in findings}
        ctx.progress(60, f"Found {len(findings)} vulnerabilities in {len(packages)} packages; building SBOM")
        artifacts: dict[str, Any] = {"engine": "trivy", "manifests": manifests}
        try:
            self._run(
                ["--scanners", "vuln", "--skip-db-update", "--format", "cyclonedx",
                 "--output", str(sbom_path), str(source)],
                ctx,
            )
            if sbom_path.stat().st_size <= MAX_SBOM_BYTES:
                sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
                artifacts["sbom"] = sbom
                artifacts["sbom_components"] = len(sbom.get("components") or [])
            else:
                artifacts["sbom_skipped"] = "SBOM larger than 20 MB"
        except TrivyError as e:  # an SBOM failure shouldn't lose the vulnerability results
            log.warning("SBOM generation failed: %s", e)
            artifacts["sbom_error"] = str(e)

        ctx.progress(80, "Checking exploit likelihood (EPSS) and known exploitation (CISA KEV)")
        artifacts["intel"] = enrich_findings(findings)
        ctx.progress(95, "Saving results")
        return ScanResult(findings=findings, artifacts=artifacts)


def trivy_available() -> bool:
    from shutil import which

    return which(get_settings().trivy_path) is not None
