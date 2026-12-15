"""Scan progress events over Redis pub/sub (consumed by the SSE endpoint)."""
import json
import logging

import redis

from jovian.config import get_settings

log = logging.getLogger(__name__)


def channel(scan_id: object) -> str:
    return f"jovian:scan-events:{scan_id}"


def cancel_key(scan_id: object) -> str:
    return f"jovian:scan-cancel:{scan_id}"


_client: redis.Redis | None = None


def client() -> redis.Redis:
    global _client
    if _client is None:
        _client = redis.Redis.from_url(get_settings().redis_url, socket_timeout=5, socket_connect_timeout=5)
    return _client


def publish(scan_id: object, payload: dict) -> None:
    """Best effort: progress events must never fail a scan."""
    try:
        client().publish(channel(scan_id), json.dumps(payload, default=str))
    except redis.RedisError as e:
        log.warning("Could not publish scan event for %s: %s", scan_id, e)


def request_cancel(scan_id: object) -> None:
    try:
        client().set(cancel_key(scan_id), "1", ex=24 * 3600)
    except redis.RedisError as e:
        log.warning("Could not set cancel flag for %s: %s", scan_id, e)


def is_cancel_requested(scan_id: object) -> bool:
    try:
        return client().exists(cancel_key(scan_id)) == 1
    except redis.RedisError:
        return False
