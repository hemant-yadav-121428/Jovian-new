import uuid

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from jovian.api.deps import DB, CurrentUser, audit, project_for, require_org_role
from jovian.models import Membership, Organization, Project
from jovian.models.enums import Role
from jovian.schemas import OrganizationOut, Page, ProjectIn, ProjectOut, ProjectUpdate

router = APIRouter(tags=["organizations & projects"])


@router.get("/organizations", response_model=list[OrganizationOut])
def list_organizations(user: CurrentUser, db: DB) -> list[OrganizationOut]:
    rows = db.execute(
        select(Organization, Membership.role)
        .join(Membership, Membership.organization_id == Organization.id)
        .where(Membership.user_id == user.id)
        .order_by(Organization.name)
    ).all()
    return [OrganizationOut(id=o.id, name=o.name, slug=o.slug, role=r) for o, r in rows]


@router.get("/projects", response_model=Page[ProjectOut])
def list_projects(
    user: CurrentUser,
    db: DB,
    organization_id: uuid.UUID | None = None,
    page: int = 1,
    size: int = 50,
) -> Page[ProjectOut]:
    size = max(1, min(size, 200))
    page = max(1, page)
    my_orgs = select(Membership.organization_id).where(Membership.user_id == user.id)
    query = select(Project).where(Project.organization_id.in_(my_orgs))
    if organization_id:
        query = query.where(Project.organization_id == organization_id)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(query.order_by(Project.name).offset((page - 1) * size).limit(size)).all()
    return Page(items=[ProjectOut.model_validate(p) for p in items], total=total or 0, page=page, size=size)


@router.post("/projects", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_project(body: ProjectIn, request: Request, user: CurrentUser, db: DB) -> ProjectOut:
    require_org_role(db, user, body.organization_id, Role.MEMBER)
    project = Project(
        organization_id=body.organization_id,
        name=body.name.strip(),
        description=body.description,
        repo_url=str(body.repo_url) if body.repo_url else None,
        default_branch=body.default_branch,
        target_url=str(body.target_url) if body.target_url else None,
    )
    db.add(project)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A project with this name already exists") from None
    audit(db, request, "project.create", actor=user, organization_id=project.organization_id,
          target_type="project", target_id=project.id)
    db.commit()
    return ProjectOut.model_validate(project)


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(project_id: uuid.UUID, user: CurrentUser, db: DB) -> ProjectOut:
    return ProjectOut.model_validate(project_for(db, user, project_id))


@router.patch("/projects/{project_id}", response_model=ProjectOut)
def update_project(
    project_id: uuid.UUID, body: ProjectUpdate, request: Request, user: CurrentUser, db: DB
) -> ProjectOut:
    project = project_for(db, user, project_id, Role.MEMBER)
    changes = body.model_dump(exclude_unset=True)
    for field, value in changes.items():
        if field in ("repo_url", "target_url") and value is not None:
            value = str(value)
        setattr(project, field, value)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "A project with this name already exists") from None
    audit(db, request, "project.update", actor=user, organization_id=project.organization_id,
          target_type="project", target_id=project.id, data={"fields": sorted(changes)})
    db.commit()
    return ProjectOut.model_validate(project)


@router.delete("/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(project_id: uuid.UUID, request: Request, user: CurrentUser, db: DB) -> Response:
    project = project_for(db, user, project_id, Role.ADMIN)
    audit(db, request, "project.delete", actor=user, organization_id=project.organization_id,
          target_type="project", target_id=project.id, data={"name": project.name})
    db.delete(project)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
