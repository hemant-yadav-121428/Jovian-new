"""Dependency licences and a per-project policy.

Trivy's licence scanner reports the licence of each package and a risk category. A project can set a
policy — denied categories (e.g. copyleft for a proprietary product) and/or specific denied SPDX
licences — and we raise a finding for each dependency whose licence breaks it.

With no policy set, licences are collected for the SBOM but nothing is flagged.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from jovian.models.enums import Severity

# Trivy licence categories, worst first, with the severity we give a violation.
CATEGORY_SEVERITY = {
    "forbidden": Severity.CRITICAL,
    "restricted": Severity.HIGH,
    "reciprocal": Severity.MEDIUM,
    "notice": Severity.LOW,
    "permissive": Severity.LOW,
    "unencumbered": Severity.LOW,
    "unknown": Severity.LOW,
}
# A sensible default a project can opt into: strong copyleft that usually conflicts with proprietary use.
COPYLEFT_PRESET = ["forbidden", "restricted"]


@dataclass
class LicensePolicy:
    denied_categories: set[str] = field(default_factory=set)
    denied_licenses: set[str] = field(default_factory=set)  # SPDX ids, upper-cased

    @classmethod
    def from_config(cls, cfg: dict | None) -> LicensePolicy:
        cfg = cfg or {}
        return cls(
            denied_categories={str(c).lower() for c in (cfg.get("denied_categories") or [])},
            denied_licenses={str(name).upper() for name in (cfg.get("denied_licenses") or [])},
        )

    @property
    def active(self) -> bool:
        return bool(self.denied_categories or self.denied_licenses)

    def violates(self, name: str, category: str) -> bool:
        return (category or "").lower() in self.denied_categories or (name or "").upper() in self.denied_licenses


@dataclass(frozen=True)
class LicenseItem:
    package: str
    name: str  # SPDX licence id, e.g. "GPL-3.0"
    category: str  # Trivy category
    manifest: str
    ecosystem: str = ""


def parse_license_results(report: dict) -> list[LicenseItem]:
    """Trivy ``--scanners license`` JSON -> one item per (package, licence)."""
    items: list[LicenseItem] = []
    for result in report.get("Results") or []:
        if result.get("Class") != "license":
            continue
        manifest = result.get("Target", "")
        ecosystem = result.get("Type", "")
        for lic in result.get("Licenses") or []:
            if not lic.get("PkgName"):
                continue  # file-level licence (e.g. a LICENSE file), not a dependency
            items.append(LicenseItem(
                package=lic["PkgName"], name=lic.get("Name") or "unknown",
                category=lic.get("Category") or "unknown", manifest=manifest, ecosystem=ecosystem,
            ))
    return items


def violations(items: list[LicenseItem], policy: LicensePolicy) -> list[LicenseItem]:
    if not policy.active:
        return []
    return [i for i in items if policy.violates(i.name, i.category)]
