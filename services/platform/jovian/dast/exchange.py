"""The HTTP request and response behind a ZAP alert, redacted, as evidence on the finding.

It shows a reviewer what ZAP sent and what came back. It is the scanner's own evidence, not independent
proof: nothing is re-tested here.

Redaction runs before anything is written to the database:
- request headers that carry credentials (Authorization, Cookie, the scan's own auth headers, common API
  keys) and Set-Cookie values are replaced with a placeholder;
- secret-looking values in the bodies (passwords, tokens, keys) are masked too.
Bodies are truncated.
"""
from __future__ import annotations

import re

from jovian.threat_model.context import redact as redact_secrets

MAX_HEADERS = 4000
MAX_BODY = 2000

# Request headers whose value is a credential; matched case-insensitively on the header name.
_SECRET_REQUEST_HEADERS = {
    "authorization", "proxy-authorization", "cookie", "x-api-key", "api-key", "apikey",
    "x-auth-token", "x-access-token", "x-csrf-token", "x-xsrf-token", "authentication",
}
_SET_COOKIE = re.compile(r"^(set-cookie2?:)(.*)$", re.I | re.M)
_PLACEHOLDER = "[redacted]"


def _redact_headers(raw: str, extra_names: set[str]) -> str:
    secret = {n.lower() for n in _SECRET_REQUEST_HEADERS | extra_names}
    out = []
    for line in (raw or "").split("\n"):
        name, sep, _ = line.partition(":")
        if sep and name.strip().lower() in secret:
            out.append(f"{name}: {_PLACEHOLDER}")
        else:
            out.append(line)
    return "\n".join(out)


def _trim(text: str, limit: int) -> str:
    text = text or ""
    return text if len(text) <= limit else text[:limit] + "\n…[truncated]"


def build_exchange(message: dict, *, auth_header_names: set[str] | None = None) -> dict:
    """A redacted {request, response} pair from a ZAP ``core/view/message`` result."""
    extra = {n.lower() for n in (auth_header_names or set())}
    req_headers = _trim(_redact_headers(message.get("requestHeader", ""), extra), MAX_HEADERS)
    resp_headers = _SET_COOKIE.sub(rf"\1 {_PLACEHOLDER}", message.get("responseHeader", ""))
    return {
        "request": {
            "headers": req_headers,
            "body": _trim(redact_secrets(message.get("requestBody", "")), MAX_BODY),
        },
        "response": {
            "headers": _trim(resp_headers, MAX_HEADERS),
            "body": _trim(redact_secrets(message.get("responseBody", "")), MAX_BODY),
        },
    }


def redact_text(text: str | None) -> str | None:
    """Belt-and-braces: strip anything that looks like a bearer token or cookie from free text."""
    if not text:
        return text
    text = re.sub(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-]+", rf"\1{_PLACEHOLDER}", text)
    text = re.sub(r"(?i)(authorization|cookie|x-api-key)\s*[:=]\s*\S+", rf"\1: {_PLACEHOLDER}", text)
    return text
