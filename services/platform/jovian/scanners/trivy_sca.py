"""SCA engine: Trivy filesystem scan of every lockfile/manifest in the source tree.

Produces one finding per (vulnerability, package, manifest), a CycloneDX SBOM, and
enriches CVEs with EPSS exploit probability and CISA KEV status.
"""
import json
import logging
from pathlib import Path
from typing import Any

from jovian.config import get_settings
from jovian.intel import enrich_findings
from jovian.models.enums import Engine, Severity
from jovian.sca import reachability
from jovian.sca.licenses import CATEGORY_SEVERITY, LicenseItem, LicensePolicy, parse_license_results, violations
from jovian.sca.osv import Pkg, advisory_ids, only_malicious
from jovian.scanners.base import FindingData, ScanContext, ScanResult, ScanTarget
from jovian.scanners.process import ToolError, run_tool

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
        # With --list-all-pkgs Trivy says whether each package is a direct or an indirect dependency.
        relationship = {p.get("ID"): p.get("Relationship") for p in result.get("Packages") or [] if p.get("ID")}
        for v in result.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID") or "UNKNOWN"
            pkg = v.get("PkgName") or "unknown"
            installed = v.get("InstalledVersion") or ""
            fixed = v.get("FixedVersion") or ""
            dependency = _dependency(relationship.get(v.get("PkgID")))
            key = (vid, pkg, manifest)
            if key in merged:
                existing = merged[key]
                versions = existing.extra["installed_versions"]
                if installed and installed not in versions:
                    versions.append(installed)
                    existing.location["version"] = ", ".join(versions)
                if dependency == "direct" or existing.extra.get("dependency") is None:
                    existing.extra["dependency"] = dependency  # direct if any installed copy is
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
                    "dependency": dependency,
                },
            )
    return list(merged.values())


def _dependency(relationship: str | None) -> str | None:
    """Trivy's relationship -> "direct" (you can upgrade it) / "indirect" (comes in through another package)."""
    if relationship in ("direct", "root", "workspace"):
        return "direct"
    if relationship == "indirect":
        return "indirect"
    return None


def all_packages(report: dict) -> list[Pkg]:
    """Every package in the tree (from ``--list-all-pkgs``), for the OSV malicious-package check."""
    seen: dict[tuple[str, str, str], Pkg] = {}
    for result in report.get("Results") or []:
        ecosystem = result.get("Type", "")
        for p in result.get("Packages") or []:
            name, version = p.get("Name"), p.get("Version")
            if name and version:
                seen[(ecosystem, name, version)] = Pkg(ecosystem=ecosystem, name=name, version=version)
    return list(seen.values())


def malicious_findings(found: dict[Pkg, list[str]], manifest_of: dict[tuple[str, str], str]) -> list[FindingData]:
    """A critical finding for each package OSV flags as malware."""
    findings = []
    for pkg, ids in found.items():
        primary = ids[0]
        findings.append(FindingData(
            rule_id=primary,
            title=f"Malicious package: {pkg.name} {pkg.version}"[:500],
            severity=Severity.CRITICAL,
            description=("OSV reports this package version as malicious (for example a typosquat, a hijacked "
                         "release, or bundled malware). Remove it and audit anywhere it may have run."),
            cwe=["CWE-506"],  # embedded malicious code
            location={
                "kind": "package", "ecosystem": pkg.ecosystem, "name": pkg.name, "version": pkg.version,
                "manifest": manifest_of.get((pkg.ecosystem, pkg.name), ""),
            },
            remediation=f"Remove {pkg.name} {pkg.version} and replace it with a trusted package.",
            extra={
                "malicious": True,
                "osv_ids": ids,
                "primary_url": f"https://osv.dev/vulnerability/{primary}",
                "references": [f"https://osv.dev/vulnerability/{i}" for i in ids[:10]],
                "dependency": None,
            },
        ))
    return findings


def license_findings(items: list[LicenseItem], policy: LicensePolicy) -> list[FindingData]:
    """A finding for each dependency whose licence breaks the project's policy."""
    findings = []
    for item in violations(items, policy):
        sev = CATEGORY_SEVERITY.get((item.category or "").lower(), Severity.LOW)
        findings.append(FindingData(
            rule_id=f"license.{item.name}",
            title=f"Disallowed licence {item.name} in {item.package}"[:500],
            severity=sev,
            description=(f"{item.package} is under {item.name} ({item.category}), which this project's "
                         "licence policy disallows."),
            location={
                "kind": "package", "ecosystem": item.ecosystem, "name": item.package,
                "version": "", "manifest": item.manifest,
            },
            remediation=("Replace the dependency with one under an allowed licence, or add an approved "
                         "exception to the project's licence policy."),
            extra={"license": item.name, "license_category": item.category, "kind": "license"},
            identity_key=f"license.{item.name}.{item.package}",
        ))
    return findings


class TrivyScanner:
    engine = Engine.SCA
    needs_source = True

    def _run(self, args: list[str], ctx: ScanContext) -> None:
        settings = get_settings()
        cmd = [
            settings.trivy_path, "fs", "--quiet", "--cache-dir", settings.trivy_cache_dir,
            "--timeout", f"{settings.trivy_timeout_seconds}s", *args,
        ]
        try:
            run_tool(cmd, ctx, timeout=settings.trivy_timeout_seconds + 60,
                     env={"TRIVY_NO_PROGRESS": "true"}, name="Trivy")
        except ToolError as e:
            raise TrivyError(str(e)) from None

    def run(self, target: ScanTarget, ctx: ScanContext) -> ScanResult:
        source = target.source_path
        if source is None:
            raise TrivyError("No source code to scan")
        report_path = ctx.workspace / "trivy.json"
        sbom_path = ctx.workspace / "sbom.cdx.json"
        policy = LicensePolicy.from_config(target.config.get("license_policy"))

        first_run = not any(Path(get_settings().trivy_cache_dir).glob("db/*"))
        ctx.progress(10, "Downloading vulnerability database (first run only), then scanning"
                     if first_run else "Scanning dependencies")
        scanners = "vuln,license" if policy.active else "vuln"
        args = ["--scanners", scanners, "--list-all-pkgs", "--format", "json", "--output", str(report_path)]
        if policy.active:
            args.insert(0, "--license-full")
        self._run([*args, str(source)], ctx)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        findings = parse_trivy_report(report)
        manifests = sorted({r.get("Target", "") for r in report.get("Results") or []})
        artifacts: dict[str, Any] = {"engine": "trivy", "manifests": manifests}

        # Where each package lives, for the malicious-package findings.
        manifest_of = {(f.location["ecosystem"], f.location["name"]): f.location["manifest"] for f in findings}

        ctx.progress(45, "Checking whether vulnerable packages are used in your code")
        artifacts["reachability"] = reachability.annotate(findings, source)

        if policy.active:
            lic_findings = license_findings(parse_license_results(report), policy)
            findings += lic_findings
            artifacts["license_violations"] = len(lic_findings)

        ctx.progress(55, "Checking for malicious packages (OSV)")
        packages = all_packages(report)
        advisories, osv_errors = advisory_ids(packages)
        mal = malicious_findings(only_malicious(advisories), manifest_of)
        findings += mal
        artifacts["packages_checked"] = len(packages)
        artifacts["malicious_packages"] = len(mal)
        warnings = []
        if osv_errors:
            artifacts["osv_errors"] = osv_errors
            warnings.append("The malicious-package check (OSV) was incomplete: " + "; ".join(sorted(set(osv_errors))))
        else:
            # What OSV knew at scan time: the baseline for "Re-check for new advisories".
            artifacts["osv_ids"] = sorted({i for ids in advisories.values() for i in ids})

        pkg_count = len({(f.location["manifest"], f.location["name"]) for f in findings})
        ctx.progress(60, f"Found {len(findings)} issues in {pkg_count} packages; building SBOM")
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
        return ScanResult(findings=findings, artifacts=artifacts, warnings=warnings,
                          # Without OSV's answer we can't say a malicious package is gone.
                          keep_open=(lambda f: "osv.dev could not be checked" if (f.extra or {}).get("malicious")
                                     else None) if osv_errors else None)


def trivy_available() -> bool:
    from shutil import which

    return which(get_settings().trivy_path) is not None
