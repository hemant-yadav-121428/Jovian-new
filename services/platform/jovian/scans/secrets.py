"""One-time secrets for a scan (private-repo token, DAST auth headers).

Kept only in Redis with a TTL and deleted when the worker reads them, so they
never land in Postgres, scan config, Celery task arguments or logs.
"""
import json

import redis

from jovian.config import get_settings
from jovian.scans.events import client


def _key(scan_id: object, name: str = "source_token") -> str:
    return f"jovian:scan-secret:{scan_id}:{name}"


def store_scan_secret(scan_id: object, name: str, value: object) -> None:
    client().set(_key(scan_id, name), json.dumps(value), ex=get_settings().source_token_ttl_seconds)


def pop_scan_secret(scan_id: object, name: str) -> object | None:
    try:
        raw = client().getdel(_key(scan_id, name))
    except redis.RedisError:
        return None
    return json.loads(raw) if raw is not None else None


def store_source_token(scan_id: object, token: str) -> None:
    store_scan_secret(scan_id, "source_token", token)


def pop_source_token(scan_id: object) -> str | None:
    value = pop_scan_secret(scan_id, "source_token")
    return str(value) if value is not None else None
