"""Domain ownership verification for DAST targets."""
import uuid

from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from jovian.api.deps import DB, NOT_FOUND, CurrentUser, audit, require_org_role
from jovian.dast.targets import TargetError, _is_valid, instructions, new_token, normalize_domain, verify_domain
from jovian.models import VerifiedDomain
from jovian.models.enums import Role
from jovian.schemas import DomainIn, DomainOut, DomainVerifyIn

router = APIRouter(tags=["domains"])


def _out(d: VerifiedDomain, *, show_instructions: bool) -> DomainOut:
    out = DomainOut.model_validate(d)
    out.verified = _is_valid(d)
    if show_instructions:
        out.instructions = instructions(d.domain, d.token)
    return out


def _domain_for(db, user, domain_id: uuid.UUID, minimum: Role) -> VerifiedDomain:
    d = db.get(VerifiedDomain, domain_id)
    if d is None:
        raise NOT_FOUND
    require_org_role(db, user, d.organization_id, minimum)
    return d


@router.get("/organizations/{organization_id}/domains", response_model=list[DomainOut])
def list_domains(organization_id: uuid.UUID, user: CurrentUser, db: DB) -> list[DomainOut]:
    role = require_org_role(db, user, organization_id, Role.VIEWER)
    rows = db.scalars(
        select(VerifiedDomain).where(VerifiedDomain.organization_id == organization_id).order_by(VerifiedDomain.domain)
    ).all()
    return [_out(d, show_instructions=role.at_least(Role.ADMIN)) for d in rows]


@router.post("/organizations/{organization_id}/domains", response_model=DomainOut, status_code=status.HTTP_201_CREATED)
def add_domain(organization_id: uuid.UUID, body: DomainIn, request: Request, user: CurrentUser, db: DB) -> DomainOut:
    require_org_role(db, user, organization_id, Role.ADMIN)
    try:
        domain = normalize_domain(body.domain)
    except TargetError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from None
    record = VerifiedDomain(organization_id=organization_id, domain=domain, token=new_token(), created_by_id=user.id)
    db.add(record)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "This domain is already added") from None
    audit(db, request, "domain.add", actor=user, organization_id=organization_id,
          target_type="domain", target_id=record.id, data={"domain": domain})
    db.commit()
    return _out(record, show_instructions=True)


@router.post("/domains/{domain_id}/verify", response_model=DomainOut)
async def verify(domain_id: uuid.UUID, body: DomainVerifyIn, request: Request, user: CurrentUser, db: DB) -> DomainOut:
    record = _domain_for(db, user, domain_id, Role.ADMIN)
    ok = await run_in_threadpool(verify_domain, record, body.method)  # DNS/HTTP lookups block
    audit(db, request, "domain.verify", actor=user, organization_id=record.organization_id,
          target_type="domain", target_id=record.id, data={"domain": record.domain, "ok": ok, "method": record.method})
    db.commit()
    if not ok:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, record.last_error)
    return _out(record, show_instructions=True)


@router.delete("/domains/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_domain(domain_id: uuid.UUID, request: Request, user: CurrentUser, db: DB) -> Response:
    record = _domain_for(db, user, domain_id, Role.ADMIN)
    audit(db, request, "domain.remove", actor=user, organization_id=record.organization_id,
          target_type="domain", target_id=record.id, data={"domain": record.domain})
    db.delete(record)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

