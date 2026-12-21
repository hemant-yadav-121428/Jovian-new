"""Exports of a project's findings: CSV (spreadsheets), SARIF 2.1.0 (code-scanning tools), PDF (people).

All exports use the same filters as the findings list; default = active (open + triaged).
"""

import csv
import io
import re
import uuid
from dataclasses import replace
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from jovian.api.deps import DB, CurrentUser, audit, project_for
from jovian.api.routes.findings import FindingFilters, filtered_findings, ordered
from jovian.findings.display import where
from jovian.models import Finding, Project, Scan
from jovian.models.enums import ACTIVE_FINDING_STATUSES, Engine, FindingStatus, Severity
from jovian.reports.pdf import build_report_html, render_pdf
from jovian.threat_model.scanner import latest_version
from jovian.threat_model.verify import check_threats, scans_done

router = APIRouter(tags=["reports"])

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub code scanning reads "security-severity" (0-10) to rank alerts.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _findings(db: Session, project_id: uuid.UUID, filters: FindingFilters) -> list[Finding]:
    if not filters.status_:
        filters.status_ = list(ACTIVE_FINDING_STATUSES)
    return list(db.scalars(ordered(filtered_findings(project_id, filters))).all())


def _filename(project: Project, ext: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]+", "-", project.name).strip("-")[:60] or "project"
    return f"jovian-{base}-{datetime.now(UTC):%Y%m%d}.{ext}"


def _cell(value: object) -> str:
    """Neutralise spreadsheet formulas (CSV injection): scanned content is untrusted."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


@router.get("/projects/{project_id}/findings/export.csv")
def export_csv(
    project_id: uuid.UUID, request: Request, user: CurrentUser, db: DB, filters: Annotated[FindingFilters, Depends()]
) -> Response:
    project = project_for(db, user, project_id)
    rows = _findings(db, project_id, filters)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(
        [
            "id",
            "severity",
            "status",
            "scanner",
            "rule",
            "title",
            "where",
            "cwe",
            "cvss",
            "epss",
            "known_exploited",
            "fixed_version",
            "first_seen",
            "last_seen",
            "status_reason",
        ]
    )
    for f in rows:
        x = f.extra or {}
        w.writerow(
            [
                _cell(v)
                for v in (
                    f.id,
                    f.severity.value,
                    f.status.value,
                    f.engine.value,
                    f.rule_id,
                    f.title,
                    where(f),
                    " ".join(f.cwe),
                    f.cvss,
                    x.get("epss"),
                    x.get("kev"),
                    x.get("fixed_version"),
                    f.first_seen_at.isoformat(),
                    f.last_seen_at.isoformat(),
                    f.status_reason,
                )
            ]
        )
    audit(
        db,
        request,
        "report.export",
        actor=user,
        organization_id=project.organization_id,
        target_type="project",
        target_id=project.id,
        data={"format": "csv", "rows": len(rows)},
    )
    db.commit()
    return Response(
        "﻿" + buf.getvalue(),  # BOM so Excel opens it as UTF-8
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{_filename(project, "csv")}"'},
    )


def _sarif_location(f: Finding) -> dict:
    loc = f.location or {}
    kind = loc.get("kind")
    if kind == "file":
        region = {
            k: v
            for k, v in (
                ("startLine", loc.get("line_start")),
                ("endLine", loc.get("line_end")),
                ("startColumn", loc.get("column")),
            )
            if v
        }
        return {
            "physicalLocation": {"artifactLocation": {"uri": loc.get("path")}, **({"region": region} if region else {})}
        }
    if kind == "package":
        return {
            "physicalLocation": {"artifactLocation": {"uri": loc.get("manifest") or ""}, "region": {"startLine": 1}},
            "logicalLocations": [{"name": f"{loc.get('name')}@{loc.get('version')}", "kind": "package"}],
        }
    if kind == "url":
        return {
            "physicalLocation": {"artifactLocation": {"uri": loc.get("url")}},
            "logicalLocations": [{"name": loc.get("parameter") or loc.get("url"), "kind": "parameter"}],
        }
    return {"logicalLocations": [{"name": str(loc.get("name") or ""), "kind": "module"}]}


def build_sarif(findings: list[Finding]) -> dict:
    runs = []
    for engine in sorted({f.engine for f in findings}, key=lambda e: e.value):
        items = [f for f in findings if f.engine == engine]
        rules: dict[str, dict] = {}
        results = []
        for f in items:
            rules.setdefault(
                f.rule_id,
                {
                    "id": f.rule_id,
                    "name": f.rule_id,
                    "shortDescription": {"text": f.title[:1000]},
                    **({"help": {"text": f.remediation[:4000]}} if f.remediation else {}),
                    "properties": {"tags": ["security", *f.cwe], "security-severity": _SECURITY_SEVERITY[f.severity]},
                },
            )
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _LEVEL[f.severity],
                    "message": {"text": (f.title + (f"\n\n{f.description}" if f.description else ""))[:8000]},
                    "locations": [_sarif_location(f)],
                    "partialFingerprints": {"jovianFingerprint/v1": f.fingerprint},
                    "properties": {"severity": f.severity.value, "status": f.status.value, "jovianId": str(f.id)},
                }
            )
        runs.append(
            {
                "tool": {"driver": {"name": f"Jovian {engine.value}", "rules": list(rules.values())}},
                "results": results,
            }
        )
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": runs}


@router.get("/projects/{project_id}/findings/export.sarif")
def export_sarif(
    project_id: uuid.UUID, request: Request, user: CurrentUser, db: DB, filters: Annotated[FindingFilters, Depends()]
) -> JSONResponse:
    project = project_for(db, user, project_id)
    rows = _findings(db, project_id, filters)
    audit(
        db,
        request,
        "report.export",
        actor=user,
        organization_id=project.organization_id,
        target_type="project",
        target_id=project.id,
        data={"format": "sarif", "rows": len(rows)},
    )
    db.commit()
    return JSONResponse(
        build_sarif(rows),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="{_filename(project, "sarif")}"'},
    )


def _scope(filters: FindingFilters) -> str:
    """What the report contains, in words: a filtered report must not look like a complete one."""
    parts = []
    if filters.engine:
        parts.append("scans: " + ", ".join(e.value for e in filters.engine))
    if filters.severity:
        parts.append("severity: " + ", ".join(s.value for s in filters.severity))
    if filters.status_:
        parts.append("status: " + ", ".join(s.value for s in filters.status_))
    if filters.kev is not None:
        parts.append("known exploited only" if filters.kev else "not known exploited")
    if filters.ai_verdict:
        parts.append("AI verdict: " + ", ".join(filters.ai_verdict))
    if filters.scan_id:
        parts.append(f"one scan ({filters.scan_id}{', new findings only' if filters.new_only else ''})")
    if filters.q:
        parts.append(f"search: {filters.q[:100]}")
    if filters.hide_ai_dismissed:
        parts.append("without findings the AI judged false alarms")
    return "Partial: " + "; ".join(parts) if parts else "All open findings, plus closed and accepted ones"


def _report_html(db: Session, project: Project, user, filters: FindingFilters, summary_only: bool) -> str:
    scope = _scope(filters)
    chosen = filters.status_ or list(FindingStatus)

    def rows(statuses) -> list[Finding]:
        wanted = [s for s in chosen if s in statuses]
        return _findings(db, project.id, replace(filters, status_=wanted)) if wanted else []

    scans = list(
        db.scalars(select(Scan).where(Scan.project_id == project.id).order_by(Scan.created_at.desc()).limit(500))
    )
    every_open = list(db.scalars(select(Finding).where(Finding.project_id == project.id,
                                                       Finding.status.in_(ACTIVE_FINDING_STATUSES))))
    checks = check_threats([f for f in every_open if f.engine == Engine.THREAT_MODEL],
                           [f for f in every_open if f.engine != Engine.THREAT_MODEL], scans_done(scans))
    return build_report_html(
        project=project,
        findings=rows(ACTIVE_FINDING_STATUSES),
        closed=rows([s for s in FindingStatus if s not in ACTIVE_FINDING_STATUSES]),
        scans=scans,
        threat_model=latest_version(db, project.id),
        threat_checks=checks,
        generated_by=user.email,
        scope=scope,
        summary_only=summary_only,
    )


@router.get("/projects/{project_id}/report.html", response_class=HTMLResponse)
def report_html(
    project_id: uuid.UUID, request: Request, user: CurrentUser, db: DB, filters: Annotated[FindingFilters, Depends()],
    summary_only: bool = False,
) -> HTMLResponse:
    """Printable report (browser "Save as PDF" works too)."""
    project = project_for(db, user, project_id)
    html = _report_html(db, project, user, filters, summary_only)
    audit(
        db,
        request,
        "report.export",
        actor=user,
        organization_id=project.organization_id,
        target_type="project",
        target_id=project.id,
        data={"format": "html"},
    )
    db.commit()
    # No scripts, no external loads: the report is data only.
    return HTMLResponse(html, headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})


@router.get("/projects/{project_id}/report.pdf")
def report_pdf(
    project_id: uuid.UUID, request: Request, user: CurrentUser, db: DB, filters: Annotated[FindingFilters, Depends()],
    summary_only: bool = False,
) -> Response:
    project = project_for(db, user, project_id)
    html = _report_html(db, project, user, filters, summary_only)
    pdf = render_pdf(html)  # sync route: FastAPI runs it in a worker thread
    audit(
        db,
        request,
        "report.export",
        actor=user,
        organization_id=project.organization_id,
        target_type="project",
        target_id=project.id,
        data={"format": "pdf", "bytes": len(pdf)},
    )
    db.commit()
    return Response(
        pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{_filename(project, "pdf")}"'},
    )
