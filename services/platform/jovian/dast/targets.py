"""Who may be scanned: domain ownership verification and DAST target checks.

Scanning a site you don't own is an attack. A DAST target must be:
- http(s), with a host name (not a bare IP) that resolves to public addresses, and
- covered by a verified domain of the project's organization:
  * DNS TXT ``_jovian-challenge.<domain>`` = token  -> covers the domain and its subdomains
  * HTTP file ``https://<domain>/.well-known/jovian-verification.txt`` = token -> exact host only
  and verified within ``dast_verification_valid_days``.
Lab hosts listed by the server admin (``dast_lab_hosts``) skip these checks: dev only.
"""
import ipaddress
import secrets
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit, urlunsplit

import dns.exception
import dns.resolver
from sqlalchemy import select
from sqlalchemy.orm import Session

from jovian.config import get_settings
from jovian.models import VerifiedDomain
from jovian.sources import SourceError, _assert_public_host

CHALLENGE_PREFIX = "_jovian-challenge"
WELL_KNOWN_PATH = "/.well-known/jovian-verification.txt"


class TargetError(Exception):
    """User-fixable problem with a DAST target or domain verification."""


@dataclass(frozen=True)
class Target:
    url: str  # normalised, no fragment
    origin: str  # scheme://host[:port]
    host: str
    lab: bool  # scanned under the dev/lab exception


def _lab_hosts() -> set[str]:
    return {h.strip().lower() for h in get_settings().dast_lab_hosts.split(",") if h.strip()}


def normalize_domain(value: str) -> str:
    d = value.strip().lower().rstrip(".")
    if "://" in d or "/" in d or ":" in d or "*" in d:
        raise TargetError("Enter a bare domain like app.example.com (no scheme, port, path or wildcard)")
    try:
        ipaddress.ip_address(d)
        raise TargetError("IP addresses can't be verified; use a domain name")
    except ValueError:
        pass
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise TargetError("Invalid domain name") from None
    labels = d.split(".")
    if len(labels) < 2 or len(d) > 253 or any(not lbl or len(lbl) > 63 for lbl in labels):
        raise TargetError("Invalid domain name")
    return d


def new_token() -> str:
    return "jovian-verify-" + secrets.token_urlsafe(24)


def instructions(domain: str, token: str) -> dict:
    return {
        "dns": {"type": "TXT", "name": f"{CHALLENGE_PREFIX}.{domain}", "value": token,
                "covers": f"{domain} and all its subdomains"},
        "http": {"url": f"https://{domain}{WELL_KNOWN_PATH}", "content": token, "covers": f"{domain} only"},
    }


# --------------------------------------------------------------------------- checks
def check_dns(domain: str, token: str) -> bool:
    try:
        answers = dns.resolver.resolve(f"{CHALLENGE_PREFIX}.{domain}", "TXT", lifetime=10)
    except (dns.exception.DNSException, OSError):
        return False
    for rdata in answers:
        if b"".join(rdata.strings).decode(errors="replace").strip() == token:
            return True
    return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # the file must be served by the host itself
        return None


def check_http(domain: str, token: str) -> bool:
    try:
        _assert_public_host(domain)
    except SourceError:
        return False
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(f"https://{domain}{WELL_KNOWN_PATH}", headers={"User-Agent": "jovian-verifier"})
    try:
        with opener.open(req, timeout=10) as resp:  # noqa: S310 — https, public host checked above
            body = resp.read(1024)
    except (urllib.error.URLError, OSError, ValueError):
        return False
    return body.decode(errors="replace").strip() == token


def verify_domain(record: VerifiedDomain, method: str | None = None) -> bool:
    """Try DNS then HTTP (or just ``method``). Updates the record; caller commits."""
    now = datetime.now(UTC)
    record.last_checked_at = now
    tried = []
    for m, check in (("dns", check_dns), ("http", check_http)):
        if method and m != method:
            continue
        tried.append(m)
        if check(record.domain, record.token):
            record.method, record.verified_at, record.last_error = m, now, None
            return True
    record.last_error = (
        f"Token not found via {' or '.join(m.upper() for m in tried)}. DNS changes can take a few minutes to appear."
    )
    return False


# --------------------------------------------------------------------------- targets
def _is_valid(record: VerifiedDomain) -> bool:
    if record.verified_at is None:
        return False
    age = datetime.now(UTC) - record.verified_at
    return age <= timedelta(days=get_settings().dast_verification_valid_days)


def check_target(db: Session, organization_id: uuid.UUID, url: str) -> Target:
    """Raise TargetError unless ``url`` may be scanned for this organization."""
    parts = urlsplit((url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise TargetError("Target must be an http:// or https:// URL")
    if parts.username or parts.password:
        raise TargetError("Don't put credentials in the target URL; use auth headers instead")
    host = parts.hostname.lower()
    clean = urlunsplit((parts.scheme, parts.netloc.lower(), parts.path or "/", parts.query, ""))
    origin = f"{parts.scheme}://{parts.netloc.lower()}"

    if host in _lab_hosts():
        return Target(url=clean, origin=origin, host=host, lab=True)

    try:
        ipaddress.ip_address(host)
        raise TargetError("Scan targets must use a verified domain name, not an IP address")
    except ValueError:
        pass
    try:
        _assert_public_host(host)
    except SourceError as e:
        raise TargetError(str(e)) from None

    domains = db.scalars(select(VerifiedDomain).where(VerifiedDomain.organization_id == organization_id)).all()
    for d in domains:
        if not _is_valid(d):
            continue
        if host == d.domain or (d.method == "dns" and host.endswith("." + d.domain)):
            return Target(url=clean, origin=origin, host=host, lab=False)
    raise TargetError(
        f"'{host}' is not a verified domain of this organization. Add and verify it under "
        "Organization → Domains before scanning (verifications expire after "
        f"{get_settings().dast_verification_valid_days} days)."
    )
