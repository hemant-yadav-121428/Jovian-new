"""View and edit a project's threat model (versioned architecture model)."""
import uuid

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import PlainTextResponse
from pydantic import ValidationError
from sqlalchemy import select

from jovian.api.deps import DB, CurrentUser, audit, project_for
from jovian.models import Finding, Project, Scan, ThreatModel
from jovian.models.enums import ACTIVE_FINDING_STATUSES, Engine, Role, ScanStatus
from jovian.schemas import ThreatModelIn, ThreatModelOut, ThreatModelVerification, ThreatModelVersionOut
from jovian.threat_model.diagram import to_mermaid
from jovian.threat_model.guidance import ASVS_VERSION
from jovian.threat_model.scanner import latest_version, save_version
from jovian.threat_model.schema import ArchitectureModel
from jovian.threat_model.verify import check_facts, check_threats, scans_done, test_plan

router = APIRouter(tags=["threat model"])


def _out(row: ThreatModel) -> ThreatModelOut:
    model = ArchitectureModel.model_validate(row.model)
    return ThreatModelOut(version=row.version, source=row.source, note=row.note, scan_id=row.scan_id,
                          created_at=row.created_at, model=row.model, diagram_mermaid=to_mermaid(model))


@router.get("/projects/{project_id}/threat-model", response_model=ThreatModelOut)
def get_threat_model(project_id: uuid.UUID, user: CurrentUser, db: DB, version: int | None = None) -> ThreatModelOut:
    project_for(db, user, project_id)
    if version is None:
        row = latest_version(db, project_id)
    else:
        row = db.scalar(select(ThreatModel).where(ThreatModel.project_id == project_id, ThreatModel.version == version))
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No threat model yet: run a threat_model scan first")
    return _out(row)


@router.get("/projects/{project_id}/threat-model/versions", response_model=list[ThreatModelVersionOut])
def list_versions(project_id: uuid.UUID, user: CurrentUser, db: DB) -> list[ThreatModelVersionOut]:
    project_for(db, user, project_id)
    rows = db.scalars(
        select(ThreatModel).where(ThreatModel.project_id == project_id).order_by(ThreatModel.version.desc())
    ).all()
    return [ThreatModelVersionOut.model_validate(r) for r in rows]


@router.put("/projects/{project_id}/threat-model", response_model=ThreatModelOut)
def edit_threat_model(project_id: uuid.UUID, body: ThreatModelIn, request: Request, user: CurrentUser,
                      db: DB) -> ThreatModelOut:
    """Save an edited model as a new version. Re-run threats on it with a threat_model scan and
    config {"model_version": N}."""
    project = project_for(db, user, project_id, Role.MEMBER)
    try:
        model = ArchitectureModel.model_validate(body.model)
    except ValidationError as e:
        problems = [f"{'.'.join(map(str, err['loc']))}: {err['msg']}" for err in e.errors()[:10]]
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, {"message": "Invalid model", "problems": problems}
        ) from None
    row = save_version(db, project.id, model, source="user", user_id=user.id, note=body.note)
    audit(db, request, "threat_model.edit", actor=user, organization_id=project.organization_id,
          target_type="project", target_id=project.id, data={"version": row.version})
    db.commit()
    return _out(row)


def _checks(db, project: Project) -> tuple[list[dict], list[Scan]]:
    rows = db.scalars(select(Finding).where(Finding.project_id == project.id,
                                            Finding.status.in_(ACTIVE_FINDING_STATUSES))).all()
    scans = db.scalars(select(Scan).where(Scan.project_id == project.id, Scan.status == ScanStatus.SUCCEEDED)
                       .order_by(Scan.finished_at.desc())).all()
    threats = [r for r in rows if r.engine == Engine.THREAT_MODEL]
    others = [r for r in rows if r.engine != Engine.THREAT_MODEL]
    return check_threats(threats, others, scans_done(scans)), list(scans)


@router.get("/projects/{project_id}/threat-model/verification", response_model=ThreatModelVerification)
def verify_threat_model(project_id: uuid.UUID, user: CurrentUser, db: DB) -> dict:
    """Each open threat against what the scans found, plus the model's statements we can check."""
    project = project_for(db, user, project_id)
    row = latest_version(db, project_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No threat model yet: run a threat_model scan first")
    checks, scans = _checks(db, project)
    sbom = next(((s.artifacts or {}).get("sbom") for s in scans if s.engine == Engine.SCA), None)
    target = next(((s.config or {}).get("target") for s in scans if s.engine == Engine.DAST), None)
    return {"version": row.version, "asvs_version": ASVS_VERSION, "threats": checks,
            "facts": check_facts(row.model, sbom, target), "has_sbom": bool(sbom), "has_website_scan": bool(target)}


@router.get("/projects/{project_id}/threat-model/test-plan.md", response_class=PlainTextResponse)
def download_test_plan(project_id: uuid.UUID, user: CurrentUser, db: DB) -> PlainTextResponse:
    project = project_for(db, user, project_id)
    checks, _ = _checks(db, project)
    if not checks:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No open threats: run a threat_model scan first")
    return PlainTextResponse(test_plan(project.name, checks), media_type="text/markdown",
                             headers={"Content-Disposition": 'attachment; filename="security-test-plan.md"'})
