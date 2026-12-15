"""Password hashing, access tokens and refresh-token helpers."""
import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from jovian.config import get_settings

_hasher = PasswordHasher()  # argon2id with library defaults
_ALGORITHM = "HS256"

ACCESS_COOKIE = "jovian_access"
REFRESH_COOKIE = "jovian_refresh"
REFRESH_COOKIE_PATH = "/api/v1/auth"


# --------------------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


# A real hash to verify against when the user doesn't exist, so login timing
# doesn't reveal which emails are registered.
DUMMY_PASSWORD_HASH = _hasher.hash(secrets.token_urlsafe(16))


# --------------------------------------------------------------------------- access tokens
class TokenError(Exception):
    pass


def create_access_token(user_id: uuid.UUID) -> tuple[str, datetime]:
    settings = get_settings()
    now = datetime.now(UTC)
    expires = now + timedelta(minutes=settings.access_token_minutes)
    payload = {
        "sub": str(user_id),
        "iss": settings.jwt_issuer,
        "iat": now,
        "exp": expires,
        "typ": "access",
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=_ALGORITHM), expires


def decode_access_token(token: str) -> uuid.UUID:
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[_ALGORITHM],
            issuer=settings.jwt_issuer,
            options={"require": ["sub", "exp", "iat", "iss"]},
        )
    except jwt.PyJWTError as e:
        raise TokenError(str(e)) from e
    if payload.get("typ") != "access":
        raise TokenError("wrong token type")
    try:
        return uuid.UUID(payload["sub"])
    except ValueError as e:
        raise TokenError("bad subject") from e


# --------------------------------------------------------------------------- refresh tokens
def new_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def refresh_expiry() -> datetime:
    return datetime.now(UTC) + timedelta(days=get_settings().refresh_token_days)
