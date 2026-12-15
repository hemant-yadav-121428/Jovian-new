import uuid
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import case, func, select

from jovian.api.deps import DB, CurrentUser, audit, finding_for, project_for, role_in_org
from jovian.models import Finding, Project, ScanFinding
from jovian.models.enums import ACTIVE_FINDING_STATUSES, Engine, FindingStatus, Role, Severity
from jovian.schemas import FindingOut, FindingUpdate, Page

router = APIRouter(tags=["findings"])

_SEVERITY_ORDER = case(
    {s.value: i for i, s in enumerate(reversed(list(Severity)))}, value=Finding.severity
)


@router.get("/projects/{project_id}/findings", response_model=Page[FindingOut])
def list_findings(
    project_id: uuid.UUID,
    user: CurrentUser,
    db: DB,
    status_: Annotated[list[FindingStatus] | None, Query(alias="status")] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    engine: Annotated[list[Engine] | None, Query()] = None,
    scan_id: uuid.UUID | None = None,
    new_only: bool = False,
    kev: bool | None = None,
    ai_verdict: Annotated[list[str] | None, Query()] = None,
    q: str | None = None,
    page: int = 1,
    size: int = 50,
) -> Page[FindingOut]:
    project_for(db, user, project_id)
    size, page = max(1, min(size, 200)), max(1, page)
    query = select(Finding).where(Finding.project_id == project_id)
    if status_:
        query = query.where(Finding.status.in_(status_))
    if severity:
        query = query.where(Finding.severity.in_(severity))
    if engine:
        query = query.where(Finding.engine.in_(engine))
    if scan_id:
        seen = select(ScanFinding.finding_id).where(ScanFinding.scan_id == scan_id)
        if new_only:
            seen = seen.where(ScanFinding.is_new.is_(True))
        query = query.where(Finding.id.in_(seen))
    if kev is not None:
        query = query.where(Finding.extra["kev"].as_boolean().is_(kev) if kev else
                            Finding.extra["kev"].as_boolean().is_not(True))
    if ai_verdict:
        query = query.where(Finding.extra["ai_triage"]["verdict"].as_string().in_(ai_verdict))
    if q:
        like = f"%{q.strip()[:200]}%"
        query = query.where(Finding.title.ilike(like) | Finding.rule_id.ilike(like))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(
        query.order_by(_SEVERITY_ORDER, Finding.last_seen_at.desc()).offset((page - 1) * size).limit(size)
    ).all()
    return Page(items=[FindingOut.model_validate(f) for f in items], total=total or 0, page=page, size=size)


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
    }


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
