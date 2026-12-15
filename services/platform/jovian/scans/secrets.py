"""One-time secrets for a scan (e.g. a private-repo access token).

Kept only in Redis with a TTL and deleted when the worker reads it, so tokens
never land in Postgres, scan config, Celery task arguments or logs.
"""
import redis

from jovian.config import get_settings
from jovian.scans.events import client


def _key(scan_id: object) -> str:
    return f"jovian:scan-secret:{scan_id}:source_token"


def store_source_token(scan_id: object, token: str) -> None:
    client().set(_key(scan_id), token, ex=get_settings().source_token_ttl_seconds)


def pop_source_token(scan_id: object) -> str | None:
    try:
        value = client().getdel(_key(scan_id))
    except redis.RedisError:
        return None
    return value.decode() if value is not None else None
