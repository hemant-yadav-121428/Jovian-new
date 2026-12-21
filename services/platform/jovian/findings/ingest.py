"""Store a scan's findings: dedupe by fingerprint, track new / fixed / reopened."""
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select, true
from sqlalchemy.orm import Session

from jovian.findings.fingerprint import fingerprint
from jovian.models import Finding, Scan, ScanFinding
from jovian.models.enums import ACTIVE_FINDING_STATUSES, FindingStatus
from jovian.scanners.base import FindingData

GONE = "No longer reported by the latest full scan"
SAME_CODE = ("No longer reported, but the scan read the same version of the code, so this is a change in the scanner "
             "or its rules and not a fix")


@dataclass
class IngestSummary:
    total: int
    new: int
    reopened: int
    fixed: int
    by_severity: dict[str, int]
    kept_open: int = 0  # not reported this time, but this scan couldn't have confirmed they are gone

    def as_dict(self) -> dict:
        return {
            "total": self.total,
            "new": self.new,
            "reopened": self.reopened,
            "fixed": self.fixed,
            "by_severity": self.by_severity,
            "kept_open": self.kept_open,
        }


def ingest_findings(db: Session, scan: Scan, findings: list[FindingData], *, partial: bool,
                    keep_open: Callable[[Finding], str | None] | None = None,
                    same_code: Callable[[Finding], bool] | None = None) -> IngestSummary:
    """Upsert findings for ``scan``. Caller commits. ``keep_open``: see ``ScanResult.keep_open``.
    ``same_code``: whether this scan read the very same commit as the one that last saw a finding."""
    now = datetime.now(UTC)
    by_fp: dict[str, FindingData] = {}
    for f in findings:
        by_fp.setdefault(fingerprint(scan.engine, f), f)  # dedupe within one scan

    existing = {
        row.fingerprint: row
        for row in db.scalars(
            select(Finding).where(Finding.project_id == scan.project_id, Finding.fingerprint.in_(list(by_fp)))
        )
    } if by_fp else {}

    new_count = reopened = 0
    severities: Counter[str] = Counter()
    seen_ids = set()
    for fp, data in by_fp.items():
        row = existing.get(fp)
        is_new = row is None
        if is_new:
            row = Finding(
                project_id=scan.project_id,
                engine=scan.engine,
                fingerprint=fp,
                status=FindingStatus.OPEN,
                first_seen_scan_id=scan.id,
                first_seen_at=now,
            )
            db.add(row)
            new_count += 1
        elif row.status == FindingStatus.FIXED:
            row.status = FindingStatus.OPEN
            row.fixed_at = None
            row.status_reason = "Reopened: seen again by a later scan"
            reopened += 1
        # Latest scanner details win; triage fields (status/assignee/reason) are kept.
        row.rule_id = data.rule_id
        row.title = data.title[:500]
        row.description = data.description
        row.severity = data.severity
        row.cvss = data.cvss
        row.cwe = list(data.cwe)
        row.owasp = list(data.owasp)
        row.location = dict(data.location)
        row.evidence = data.evidence or data.snippet
        row.remediation = data.remediation
        row.extra = dict(data.extra)
        row.last_seen_scan_id = scan.id
        row.last_seen_at = now
        db.flush()
        seen_ids.add(row.id)
        db.add(ScanFinding(scan_id=scan.id, finding_id=row.id, is_new=is_new))
        severities[data.severity.value] += 1

    fixed = kept_open = 0
    if not partial:
        stale = db.scalars(
            select(Finding).where(
                Finding.project_id == scan.project_id,
                Finding.engine == scan.engine,
                Finding.status.in_(ACTIVE_FINDING_STATUSES),
                Finding.id.not_in(seen_ids) if seen_ids else true(),
            )
        )
        for row in stale:
            if keep_open is not None and keep_open(row):
                kept_open += 1
                continue
            row.status = FindingStatus.FIXED
            row.fixed_at = now
            row.status_reason = SAME_CODE if same_code and same_code(row) else GONE
            fixed += 1

    return IngestSummary(
        total=len(by_fp), new=new_count, reopened=reopened, fixed=fixed, by_severity=dict(severities),
        kept_open=kept_open,
    )
