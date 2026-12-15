"""Request dependencies: authentication, organization roles and object access.

Rule: anything a caller may not see returns 404, never 403, so ids can't be probed.
"""
import uuid
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from jovian.db import get_db
from jovian.models import AuditEvent, Finding, Membership, Project, Scan, User
from jovian.models.enums import Role
from jovian.security import ACCESS_COOKIE, TokenError, decode_access_token

DB = Annotated[Session, Depends(get_db)]

NOT_FOUND = HTTPException(status.HTTP_404_NOT_FOUND, "Not found")


def _token_from_request(request: Request) -> str | None:
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer "):
        return header[7:]
    return request.cookies.get(ACCESS_COOKIE)


def get_current_user(request: Request, db: DB) -> User:
    unauthorized = HTTPException(
        status.HTTP_401_UNAUTHORIZED, "Not authenticated", headers={"WWW-Authenticate": "Bearer"}
    )
    token = _token_from_request(request)
    if not token:
        raise unauthorized
    try:
        user_id = decode_access_token(token)
    except TokenError:
        raise unauthorized from None
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise unauthorized
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def role_in_org(db: Session, user_id: uuid.UUID, organization_id: uuid.UUID) -> Role | None:
    return db.scalar(
        select(Membership.role).where(
            Membership.user_id == user_id, Membership.organization_id == organization_id
        )
    )


def require_org_role(db: Session, user: User, organization_id: uuid.UUID, minimum: Role) -> Role:
    role = role_in_org(db, user.id, organization_id)
    if role is None:
        raise NOT_FOUND
    if not role.at_least(minimum):
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires {minimum.value} role")
    return role


def project_for(db: Session, user: User, project_id: uuid.UUID, minimum: Role = Role.VIEWER) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        raise NOT_FOUND
    require_org_role(db, user, project.organization_id, minimum)
    return project


def scan_for(db: Session, user: User, scan_id: uuid.UUID, minimum: Role = Role.VIEWER) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise NOT_FOUND
    project_for(db, user, scan.project_id, minimum)
    return scan


def finding_for(db: Session, user: User, finding_id: uuid.UUID, minimum: Role = Role.VIEWER) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise NOT_FOUND
    project_for(db, user, finding.project_id, minimum)
    return finding


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def audit(
    db: Session,
    request: Request | None,
    action: str,
    *,
    actor: User | None = None,
    organization_id: uuid.UUID | None = None,
    target_type: str | None = None,
    target_id: object | None = None,
    data: dict | None = None,
) -> None:
    """Record a security-relevant action. Caller commits."""
    db.add(
        AuditEvent(
            organization_id=organization_id,
            actor_id=actor.id if actor else None,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            data=data or {},
            ip_address=client_ip(request) if request else None,
        )
    )
