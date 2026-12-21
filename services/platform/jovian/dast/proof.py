"""Turn a ZAP HTTP message into redacted proof of a finding.

When the active scanner confirms an injection-type issue, it records the request it sent and the
response that proved it. We keep a trimmed, redacted copy as evidence: enough to see what was sent and
why it confirms the issue, with nothing sensitive in it.

Redaction, always:
- request headers that carry credentials (Authorization, Cookie, the scan's own auth headers, common API
  keys) are replaced with a placeholder, so the scan's login is never stored or shown.
- Set-Cookie values in the response are replaced for the same reason.
Bodies are truncated. This runs before anything is written to the database.
"""
from __future__ import annotations

import re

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


def build_proof(message: dict, *, auth_header_names: set[str] | None = None) -> dict:
    """A redacted {request, response} pair from a ZAP ``core/view/message`` result."""
    extra = {n.lower() for n in (auth_header_names or set())}
    req_headers = _trim(_redact_headers(message.get("requestHeader", ""), extra), MAX_HEADERS)
    resp_headers = _SET_COOKIE.sub(rf"\1 {_PLACEHOLDER}", message.get("responseHeader", ""))
    return {
        "request": {
            "headers": req_headers,
            "body": _trim(message.get("requestBody", ""), MAX_BODY),
        },
        "response": {
            "headers": _trim(resp_headers, MAX_HEADERS),
            "body": _trim(message.get("responseBody", ""), MAX_BODY),
        },
    }


def redact_text(text: str | None) -> str | None:
    """Belt-and-braces: strip anything that looks like a bearer token or cookie from free text."""
    if not text:
        return text
    text = re.sub(r"(?i)\b(bearer\s+)[A-Za-z0-9._\-]+", rf"\1{_PLACEHOLDER}", text)
    text = re.sub(r"(?i)(authorization|cookie|x-api-key)\s*[:=]\s*\S+", rf"\1: {_PLACEHOLDER}", text)
    return text
