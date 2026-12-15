"""Failed-login throttling (per email and per client IP), stored in Redis.

Fails open: if Redis is unavailable, logins are not blocked (availability over
throttling); the problem is logged.
"""
import hashlib
import logging

import redis

from jovian.config import get_settings
from jovian.scans.events import client

log = logging.getLogger(__name__)


def _keys(email: str, ip: str | None) -> tuple[str, str]:
    email_hash = hashlib.sha256(email.lower().encode()).hexdigest()[:32]  # no raw emails in Redis
    return f"jovian:login-fail:email:{email_hash}", f"jovian:login-fail:ip:{ip or 'unknown'}"


def retry_after_seconds(email: str, ip: str | None) -> int | None:
    """Seconds until another attempt is allowed, or None if not throttled."""
    s = get_settings()
    email_key, ip_key = _keys(email, ip)
    try:
        r = client()
        email_count, ip_count = (int(v or 0) for v in r.mget(email_key, ip_key))
        blocked = []
        if email_count >= s.login_max_failures_per_email:
            blocked.append(email_key)
        if ip_count >= s.login_max_failures_per_ip:
            blocked.append(ip_key)
        if not blocked:
            return None
        return max(max(r.ttl(k), 1) for k in blocked)
    except redis.RedisError as e:
        log.warning("Login throttle check skipped: %s", e)
        return None


def record_failure(email: str, ip: str | None) -> None:
    window = get_settings().login_failure_window_seconds
    try:
        pipe = client().pipeline()
        for key in _keys(email, ip):
            pipe.incr(key)
            pipe.expire(key, window, nx=True)  # window starts at the first failure
        pipe.execute()
    except redis.RedisError as e:
        log.warning("Could not record login failure: %s", e)


def clear_failures(email: str, ip: str | None) -> None:
    try:
        client().delete(_keys(email, ip)[0])  # only the email counter; IP keeps protecting others
    except redis.RedisError as e:
        log.warning("Could not clear login failures: %s", e)
