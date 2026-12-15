"""Registration, login, token refresh (with rotation and reuse detection) and logout.

Browsers get two HTTP-only cookies: a short-lived access token and a refresh token
scoped to /api/v1/auth. API clients may send the access token as a Bearer header.
"""
import re
import secrets
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from jovian.api import ratelimit
from jovian.api.deps import DB, CurrentUser, audit
from jovian.config import get_settings
from jovian.models import AuthSession, Membership, Organization, User
from jovian.models.enums import Role
from jovian.schemas import AuthOut, LoginIn, MembershipOut, MeOut, RegisterIn, UserOut
from jovian.security import (
    ACCESS_COOKIE,
    DUMMY_PASSWORD_HASH,
    REFRESH_COOKIE,
    REFRESH_COOKIE_PATH,
    create_access_token,
    hash_password,
    hash_token,
    new_refresh_token,
    password_needs_rehash,
    refresh_expiry,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])

INVALID_LOGIN = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")


# --------------------------------------------------------------------------- helpers
def _slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60] or "workspace"


def _unique_slug(db: Session, base: str) -> str:
    slug = base
    while db.scalar(select(Organization.id).where(Organization.slug == slug)):
        slug = f"{base}-{secrets.token_hex(3)}"
    return slug


def _start_session(db: Session, request: Request, response: Response, user: User) -> tuple[AuthOut, AuthSession]:
    """Create a refresh session, set both cookies. Caller commits."""
    settings = get_settings()
    refresh = new_refresh_token()
    session = AuthSession(
        user_id=user.id,
        token_hash=hash_token(refresh),
        expires_at=refresh_expiry(),
        user_agent=(request.headers.get("user-agent") or "")[:400],
        ip_address=request.client.host if request.client else None,
    )
    db.add(session)
    db.flush()
    access, access_expires = create_access_token(user.id)
    common = {"httponly": True, "secure": settings.cookie_secure, "samesite": "lax"}
    response.set_cookie(
        ACCESS_COOKIE, access, max_age=settings.access_token_minutes * 60, path="/api", **common
    )
    response.set_cookie(
        REFRESH_COOKIE,
        refresh,
        max_age=settings.refresh_token_days * 86400,
        path=REFRESH_COOKIE_PATH,
        **common,
    )
    return AuthOut(user=UserOut.model_validate(user), access_token_expires_at=access_expires), session


def _clear_cookies(response: Response) -> None:
    response.delete_cookie(ACCESS_COOKIE, path="/api")
    response.delete_cookie(REFRESH_COOKIE, path=REFRESH_COOKIE_PATH)


# --------------------------------------------------------------------------- routes
@router.post("/register", response_model=AuthOut, status_code=status.HTTP_201_CREATED)
def register(body: RegisterIn, request: Request, response: Response, db: DB) -> AuthOut:
    if db.scalar(select(User.id).where(User.email == body.email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists")

    user = User(email=body.email, password_hash=hash_password(body.password), full_name=body.full_name)
    local_part = body.email.split("@", 1)[0]
    org = Organization(name=f"{body.full_name or local_part}'s workspace", slug=_unique_slug(db, _slugify(local_part)))
    db.add_all([user, org])
    db.flush()
    db.add(Membership(user_id=user.id, organization_id=org.id, role=Role.OWNER))
    audit(db, request, "user.register", actor=user, organization_id=org.id, target_type="user", target_id=user.id)
    out, _ = _start_session(db, request, response, user)
    try:
        db.commit()
    except IntegrityError:  # concurrent registration with the same email
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists") from None
    return out


@router.post("/login", response_model=AuthOut)
def login(body: LoginIn, request: Request, response: Response, db: DB) -> AuthOut:
    ip = request.client.host if request.client else None
    wait = ratelimit.retry_after_seconds(body.email, ip)
    if wait is not None:
        audit(db, request, "user.login_throttled", target_type="email", data={"retry_after": wait})
        db.commit()
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many failed sign-in attempts. Try again later.",
            headers={"Retry-After": str(wait)},
        )

    user = db.scalar(select(User).where(User.email == body.email))
    if user is None:
        verify_password(DUMMY_PASSWORD_HASH, body.password)  # equalize timing
        ratelimit.record_failure(body.email, ip)
        raise INVALID_LOGIN
    if not verify_password(user.password_hash, body.password) or not user.is_active:
        ratelimit.record_failure(body.email, ip)
        audit(db, request, "user.login_failed", actor=user, target_type="user", target_id=user.id)
        db.commit()
        raise INVALID_LOGIN
    ratelimit.clear_failures(body.email, ip)
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.last_login_at = datetime.now(UTC)
    audit(db, request, "user.login", actor=user, target_type="user", target_id=user.id)
    out, _ = _start_session(db, request, response, user)
    db.commit()
    return out


@router.post("/refresh", response_model=AuthOut)
def refresh(request: Request, response: Response, db: DB) -> AuthOut:
    token = request.cookies.get(REFRESH_COOKIE)
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "Session expired")
    if not token:
        raise unauthorized
    session = db.scalar(select(AuthSession).where(AuthSession.token_hash == hash_token(token)))
    now = datetime.now(UTC)
    if session is None:
        _clear_cookies(response)
        raise unauthorized
    if session.revoked_at is not None:
        # A rotated-out token was presented again: likely stolen. End every session of this user.
        db.execute(
            update(AuthSession)
            .where(AuthSession.user_id == session.user_id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        audit(db, request, "session.reuse_detected", target_type="user", target_id=session.user_id)
        db.commit()
        _clear_cookies(response)
        raise unauthorized
    user = db.get(User, session.user_id)
    if session.expires_at <= now or user is None or not user.is_active:
        session.revoked_at = now
        db.commit()
        _clear_cookies(response)
        raise unauthorized

    session.revoked_at = now
    out, new_session = _start_session(db, request, response, user)
    session.replaced_by_id = new_session.id
    db.commit()
    return out


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, db: DB) -> Response:
    token = request.cookies.get(REFRESH_COOKIE)
    if token:
        session = db.scalar(select(AuthSession).where(AuthSession.token_hash == hash_token(token)))
        if session and session.revoked_at is None:
            session.revoked_at = datetime.now(UTC)
            audit(db, request, "user.logout", target_type="user", target_id=session.user_id)
            db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    _clear_cookies(response)
    return response


@router.get("/me", response_model=MeOut)
def me(user: CurrentUser, db: DB) -> MeOut:
    rows = db.execute(
        select(Membership.organization_id, Organization.name, Membership.role)
        .join(Organization, Organization.id == Membership.organization_id)
        .where(Membership.user_id == user.id)
        .order_by(Organization.name)
    ).all()
    return MeOut(
        user=UserOut.model_validate(user),
        memberships=[MembershipOut(organization_id=r[0], organization_name=r[1], role=r[2]) for r in rows],
    )
