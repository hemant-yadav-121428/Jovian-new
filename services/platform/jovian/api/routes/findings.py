import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import case, func, select

from jovian.api.deps import DB, CurrentUser, audit, finding_for, project_for, role_in_org
from jovian.findings.priority import prioritize
from jovian.models import Finding, Project, Scan, ScanFinding
from jovian.models.enums import ACTIVE_FINDING_STATUSES, Engine, FindingStatus, Role, ScanStatus, Severity
from jovian.sca.recheck import new_advisories
from jovian.schemas import FindingOut, FindingUpdate, Page, PrioritiesOut

router = APIRouter(tags=["findings"])

SEVERITY_ORDER = case(
    {s.value: i for i, s in enumerate(reversed(list(Severity)))}, value=Finding.severity
)


@dataclass
class FindingFilters:
    """Filters shared by the findings list and the exports (CSV, SARIF, PDF)."""

    status_: Annotated[list[FindingStatus] | None, Query(alias="status")] = None
    severity: Annotated[list[Severity] | None, Query()] = None
    engine: Annotated[list[Engine] | None, Query()] = None
    scan_id: uuid.UUID | None = None
    new_only: bool = False
    kev: bool | None = None
    ai_verdict: Annotated[list[str] | None, Query()] = None
    # Hide only what the AI reviewed and called a false positive; unreviewed findings stay visible.
    hide_ai_dismissed: bool = False
    q: str | None = None


def filtered_findings(project_id: uuid.UUID, f: FindingFilters):
    query = select(Finding).where(Finding.project_id == project_id)
    if f.status_:
        query = query.where(Finding.status.in_(f.status_))
    if f.severity:
        query = query.where(Finding.severity.in_(f.severity))
    if f.engine:
        query = query.where(Finding.engine.in_(f.engine))
    if f.scan_id:
        seen = select(ScanFinding.finding_id).where(ScanFinding.scan_id == f.scan_id)
        if f.new_only:
            seen = seen.where(ScanFinding.is_new.is_(True))
        query = query.where(Finding.id.in_(seen))
    if f.kev is not None:
        query = query.where(Finding.extra["kev"].as_boolean().is_(f.kev) if f.kev else
                            Finding.extra["kev"].as_boolean().is_not(True))
    if f.ai_verdict:
        query = query.where(_ai_verdict().in_(f.ai_verdict))
    if f.hide_ai_dismissed:
        query = query.where(func.coalesce(_ai_verdict(), "") != "false_positive")
    if f.q:
        like = f"%{f.q.strip()[:200]}%"
        query = query.where(Finding.title.ilike(like) | Finding.rule_id.ilike(like))
    return query


def ordered(query):
    return query.order_by(SEVERITY_ORDER, Finding.last_seen_at.desc())


@router.get("/projects/{project_id}/findings", response_model=Page[FindingOut])
def list_findings(
    project_id: uuid.UUID,
    user: CurrentUser,
    db: DB,
    filters: Annotated[FindingFilters, Depends()],
    page: int = 1,
    size: int = 50,
) -> Page[FindingOut]:
    project_for(db, user, project_id)
    size, page = max(1, min(size, 200)), max(1, page)
    query = filtered_findings(project_id, filters)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(ordered(query).offset((page - 1) * size).limit(size)).all()
    return Page(items=[FindingOut.model_validate(f) for f in items], total=total or 0, page=page, size=size)


def _ai_verdict():
    return Finding.extra["ai_triage"]["verdict"].as_string()


@router.get("/projects/{project_id}/findings/summary")
def findings_summary(project_id: uuid.UUID, user: CurrentUser, db: DB) -> dict:
    """Counts for dashboards: active (open + triaged) findings by severity and engine, all by status."""
    project_for(db, user, project_id)
    active = Finding.status.in_(ACTIVE_FINDING_STATUSES)
    base = select(func.count()).select_from(Finding).where(Finding.project_id == project_id)

    def grouped(column, *where):
        rows = db.execute(
            select(column, func.count()).where(Finding.project_id == project_id, *where).group_by(column)
        ).all()
        return {(k.value if hasattr(k, "value") else str(k)): n for k, n in rows}

    return {
        "active_by_severity": grouped(Finding.severity, active),
        "active_by_engine": grouped(Finding.engine, active),
        "by_status": grouped(Finding.status),
        "active_total": db.scalar(base.where(active)) or 0,
        "known_exploited": db.scalar(base.where(active, Finding.extra["kev"].as_boolean().is_(True))) or 0,
        # Active findings the AI reviewed and called false positives (hidden by default in the list).
        "ai_dismissed": db.scalar(base.where(active, _ai_verdict() == "false_positive")) or 0,
    }


MAX_PRIORITIZED_FINDINGS = 20_000


@router.get("/projects/{project_id}/priorities", response_model=PrioritiesOut)
def priorities(project_id: uuid.UUID, user: CurrentUser, db: DB, limit: int = 20) -> dict:
    """Open findings merged into issues and ranked: "fix these first, and here's why"."""
    project_for(db, user, project_id)
    rows = db.scalars(
        select(Finding)
        .where(Finding.project_id == project_id, Finding.status.in_(ACTIVE_FINDING_STATUSES))
        .order_by(SEVERITY_ORDER, Finding.last_seen_at.desc())
        .limit(MAX_PRIORITIZED_FINDINGS)
    ).all()
    issues = prioritize(list(rows))
    limit = max(1, min(limit, 500))
    return {
        "issues": [i.as_dict() for i in issues[:limit]],
        "total_issues": len(issues),
        "total_findings": len(rows),
    }


@router.get("/projects/{project_id}/sca/recheck")
def sca_recheck(project_id: uuid.UUID, user: CurrentUser, db: DB) -> dict:
    """Re-check the latest SBOM against OSV for advisories published since the last scan.

    Read-only: it reports new CVEs and newly-flagged malicious packages affecting the pinned
    dependencies, so you know to rescan — without cloning the code again.
    """
    project_for(db, user, project_id)
    scan = db.scalars(
        select(Scan)
        .where(Scan.project_id == project_id, Scan.engine == Engine.SCA, Scan.status == ScanStatus.SUCCEEDED)
        .order_by(Scan.finished_at.desc())
        .limit(1)
    ).first()
    sbom = (scan.artifacts or {}).get("sbom") if scan else None
    if not sbom:
        return {"status": "no_sbom", "new": [], "checked_at": _now_iso()}

    known = (scan.artifacts or {}).get("osv_ids")
    if known is None:  # scanned before the baseline was saved, or OSV was unreachable then
        return {"status": "no_baseline", "new": [], "checked_at": _now_iso()}

    new, errors = new_advisories(sbom, set(known))
    return {
        "status": "incomplete" if errors else "ok",
        "scan_id": str(scan.id),
        "packages": len(sbom.get("components") or []),
        "new": new[:200],
        "new_count": len(new),
        "malicious_count": sum(1 for a in new if a["malicious"]),
        "errors": errors,
        "checked_at": _now_iso(),
    }


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


@router.get("/projects/{project_id}/findings/trend")
def findings_trend(project_id: uuid.UUID, user: CurrentUser, db: DB, days: int = 90) -> list[dict]:
    """Open issues by severity at the end of each week, oldest first (last point = now).

    "Open" = first seen on or before the point and not fixed by then. Issues currently marked
    false positive / accepted risk are left out (their history isn't tracked per day).
    """
    project_for(db, user, project_id)
    days = max(7, min(days, 365))
    rows = db.execute(
        select(Finding.severity, Finding.first_seen_at, Finding.fixed_at).where(
            Finding.project_id == project_id,
            Finding.status.not_in([FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK]),
        )
    ).all()
    now = datetime.now(UTC)
    points = []
    for i in range(days // 7, -1, -1):
        at = now - timedelta(days=7 * i)
        counts = {s.value: 0 for s in Severity}
        for severity, first_seen, fixed_at in rows:
            if first_seen <= at and (fixed_at is None or fixed_at > at):
                counts[severity.value] += 1
        points.append({"date": at.date().isoformat(), **counts})
    return points


@router.get("/findings/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: uuid.UUID, user: CurrentUser, db: DB) -> FindingOut:
    return FindingOut.model_validate(finding_for(db, user, finding_id))


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: uuid.UUID, body: FindingUpdate, request: Request, user: CurrentUser, db: DB
) -> FindingOut:
    finding = finding_for(db, user, finding_id, Role.MEMBER)
    project = db.get(Project, finding.project_id)
    changes = body.model_dump(exclude_unset=True)

    if "assignee_id" in changes and changes["assignee_id"] is not None:
        assignee_role = role_in_org(db, changes["assignee_id"], project.organization_id)
        if assignee_role is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Assignee is not a member of this organization")
    if changes.get("status") in (FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED_RISK) and not (
        changes.get("status_reason") or "").strip():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "A reason is required for this status")

    before = {k: getattr(finding, k) for k in changes}
    for field, value in changes.items():
        setattr(finding, field, value)
    audit(db, request, "finding.update", actor=user, organization_id=project.organization_id,
          target_type="finding", target_id=finding.id,
          data={k: {"from": str(before[k]), "to": str(v)} for k, v in changes.items()})
    db.commit()
    return FindingOut.model_validate(finding)
