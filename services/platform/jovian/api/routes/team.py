"""Organization members and invitations (shareable links; no email service needed).

Rules:
- Admins manage members and invites; only owners can grant or remove the owner role.
- An organization always keeps at least one owner.
- Invite tokens are random, stored as SHA-256 only, expire after 7 days and can be revoked.
- Accepting requires signing in with the invited email address, so a forwarded link
  can't be used by someone else.
"""

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import func, select

from jovian.api.deps import DB, NOT_FOUND, CurrentUser, audit, require_org_role
from jovian.models import Membership, Organization, OrgInvite, User
from jovian.models.enums import Role
from jovian.schemas import (
    InviteAcceptIn,
    InviteCreated,
    InviteIn,
    InviteOut,
    MemberOut,
    MemberUpdate,
    OrganizationOut,
)
from jovian.security import hash_token

router = APIRouter(tags=["team"])

INVITE_DAYS = 7


def _owners(db, organization_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(Membership)
            .where(Membership.organization_id == organization_id, Membership.role == Role.OWNER)
        )
        or 0
    )


def _check_can_assign(actor_role: Role, role: Role) -> None:
    if role == Role.OWNER and actor_role != Role.OWNER:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only owners can grant the owner role")


@router.get("/organizations/{organization_id}/members", response_model=list[MemberOut])
def list_members(organization_id: uuid.UUID, user: CurrentUser, db: DB) -> list[MemberOut]:
    require_org_role(db, user, organization_id, Role.VIEWER)
    rows = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == organization_id)
        .order_by(User.email)
    ).all()
    return [
        MemberOut(user_id=u.id, email=u.email, full_name=u.full_name, role=m.role, joined_at=m.created_at)
        for m, u in rows
    ]


@router.patch("/organizations/{organization_id}/members/{user_id}", response_model=MemberOut)
def change_role(
    organization_id: uuid.UUID, user_id: uuid.UUID, body: MemberUpdate, request: Request, user: CurrentUser, db: DB
) -> MemberOut:
    actor_role = require_org_role(db, user, organization_id, Role.ADMIN)
    m = db.scalar(
        select(Membership).where(Membership.organization_id == organization_id, Membership.user_id == user_id)
    )
    if m is None:
        raise NOT_FOUND
    _check_can_assign(actor_role, body.role)
    if m.role == Role.OWNER and actor_role != Role.OWNER:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only owners can change an owner's role")
    if m.role == Role.OWNER and body.role != Role.OWNER and _owners(db, organization_id) <= 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "An organization needs at least one owner")
    old = m.role
    m.role = body.role
    audit(
        db,
        request,
        "member.role_change",
        actor=user,
        organization_id=organization_id,
        target_type="user",
        target_id=user_id,
        data={"from": old.value, "to": body.role.value},
    )
    db.commit()
    member = db.get(User, user_id)
    return MemberOut(
        user_id=member.id, email=member.email, full_name=member.full_name, role=m.role, joined_at=m.created_at
    )


@router.delete("/organizations/{organization_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(
    organization_id: uuid.UUID, user_id: uuid.UUID, request: Request, user: CurrentUser, db: DB
) -> Response:
    leaving_self = user_id == user.id
    actor_role = require_org_role(db, user, organization_id, Role.VIEWER if leaving_self else Role.ADMIN)
    m = db.scalar(
        select(Membership).where(Membership.organization_id == organization_id, Membership.user_id == user_id)
    )
    if m is None:
        raise NOT_FOUND
    if m.role == Role.OWNER and not leaving_self and actor_role != Role.OWNER:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only owners can remove an owner")
    if m.role == Role.OWNER and _owners(db, organization_id) <= 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "An organization needs at least one owner")
    db.delete(m)
    audit(
        db,
        request,
        "member.leave" if leaving_self else "member.remove",
        actor=user,
        organization_id=organization_id,
        target_type="user",
        target_id=user_id,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- invites
@router.get("/organizations/{organization_id}/invites", response_model=list[InviteOut])
def list_invites(organization_id: uuid.UUID, user: CurrentUser, db: DB) -> list[InviteOut]:
    require_org_role(db, user, organization_id, Role.ADMIN)
    rows = db.scalars(
        select(OrgInvite)
        .where(
            OrgInvite.organization_id == organization_id,
            OrgInvite.accepted_at.is_(None),
            OrgInvite.revoked_at.is_(None),
            OrgInvite.expires_at > datetime.now(UTC),
        )
        .order_by(OrgInvite.created_at.desc())
    ).all()
    return [InviteOut.model_validate(r) for r in rows]


@router.post(
    "/organizations/{organization_id}/invites", response_model=InviteCreated, status_code=status.HTTP_201_CREATED
)
def create_invite(
    organization_id: uuid.UUID, body: InviteIn, request: Request, user: CurrentUser, db: DB
) -> InviteCreated:
    actor_role = require_org_role(db, user, organization_id, Role.ADMIN)
    _check_can_assign(actor_role, body.role)
    existing = db.scalar(
        select(Membership.id)
        .join(User, User.id == Membership.user_id)
        .where(Membership.organization_id == organization_id, User.email == body.email)
    )
    if existing:
        raise HTTPException(status.HTTP_409_CONFLICT, "This person is already a member")
    token = "inv_" + secrets.token_urlsafe(32)
    invite = OrgInvite(
        organization_id=organization_id,
        email=body.email,
        role=body.role,
        token_hash=hash_token(token),
        created_by_id=user.id,
        expires_at=datetime.now(UTC) + timedelta(days=INVITE_DAYS),
    )
    db.add(invite)
    db.flush()
    audit(
        db,
        request,
        "invite.create",
        actor=user,
        organization_id=organization_id,
        target_type="invite",
        target_id=invite.id,
        data={"email": body.email, "role": body.role.value},
    )
    db.commit()
    return InviteCreated(**InviteOut.model_validate(invite).model_dump(), token=token)


@router.delete("/invites/{invite_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_invite(invite_id: uuid.UUID, request: Request, user: CurrentUser, db: DB) -> Response:
    invite = db.get(OrgInvite, invite_id)
    if invite is None:
        raise NOT_FOUND
    require_org_role(db, user, invite.organization_id, Role.ADMIN)
    invite.revoked_at = datetime.now(UTC)
    audit(
        db,
        request,
        "invite.revoke",
        actor=user,
        organization_id=invite.organization_id,
        target_type="invite",
        target_id=invite.id,
    )
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/invites/accept", response_model=OrganizationOut)
def accept_invite(body: InviteAcceptIn, request: Request, user: CurrentUser, db: DB) -> OrganizationOut:
    invite = db.scalar(select(OrgInvite).where(OrgInvite.token_hash == hash_token(body.token)))
    invalid = HTTPException(status.HTTP_404_NOT_FOUND, "This invite link is invalid or has expired")
    if invite is None or invite.revoked_at or invite.accepted_at or invite.expires_at <= datetime.now(UTC):
        raise invalid
    if invite.email != user.email:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"This invite is for another email address. Sign in as {invite.email} to accept it.",
        )
    existing = db.scalar(
        select(Membership).where(Membership.organization_id == invite.organization_id, Membership.user_id == user.id)
    )
    if existing is None:
        db.add(Membership(user_id=user.id, organization_id=invite.organization_id, role=invite.role))
    invite.accepted_at = datetime.now(UTC)
    audit(
        db,
        request,
        "invite.accept",
        actor=user,
        organization_id=invite.organization_id,
        target_type="invite",
        target_id=invite.id,
        data={"role": invite.role.value},
    )
    db.commit()
    org = db.get(Organization, invite.organization_id)
    role = existing.role if existing else invite.role
    return OrganizationOut(id=org.id, name=org.name, slug=org.slug, role=role)
