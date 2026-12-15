"""View and edit a project's threat model (versioned architecture model)."""
import uuid

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy import select

from jovian.api.deps import DB, CurrentUser, audit, project_for
from jovian.models import ThreatModel
from jovian.models.enums import Role
from jovian.schemas import ThreatModelIn, ThreatModelOut, ThreatModelVersionOut
from jovian.threat_model.diagram import to_mermaid
from jovian.threat_model.scanner import latest_version, save_version
from jovian.threat_model.schema import ArchitectureModel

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
