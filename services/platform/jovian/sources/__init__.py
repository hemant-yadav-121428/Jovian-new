"""Getting source code into a scan workspace: git clone or an uploaded ZIP.

Safety rules:
- Repositories: HTTPS only, no credentials embedded in the URL, and the host must not
  resolve to a private / loopback / link-local address (stops scans being used to
  reach internal services). Access tokens go to git through environment config
  (never the URL, argv or .git/config) and are scrubbed from error messages.
- ZIPs: no absolute paths or ``..``, symlinks skipped, file-count and total-size
  limits enforced while extracting (not just from the declared sizes).
"""
import base64
import ipaddress
import os
import shutil
import socket
import stat
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from jovian.config import get_settings


class SourceError(Exception):
    """A problem the user can fix (bad URL, auth failure, archive too big...)."""


@dataclass(frozen=True)
class RepoRef:
    url: str
    host: str
    provider: str  # github | gitlab | azure | generic


# --------------------------------------------------------------------------- repo URLs
def _provider(host: str) -> str:
    host = host.lower()
    if host == "github.com":
        return "github"
    if host == "gitlab.com" or host.startswith("gitlab."):
        return "gitlab"
    if host == "dev.azure.com" or host.endswith(".visualstudio.com"):
        return "azure"
    return "generic"


def _assert_public_host(host: str) -> None:
    if get_settings().allow_private_source_hosts:
        return
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise SourceError(f"Cannot resolve host '{host}'") from None
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise SourceError(f"Host '{host}' resolves to a non-public address; refusing to clone")


def validate_repo_url(url: str) -> RepoRef:
    parts = urlsplit(url.strip())
    if parts.scheme != "https":
        raise SourceError("Repository URL must use https://")
    if not parts.hostname:
        raise SourceError("Repository URL has no host")
    if parts.username or parts.password:
        raise SourceError("Don't put credentials in the URL; pass an access token instead")
    if parts.port not in (None, 443):
        raise SourceError("Only the default HTTPS port is supported")
    _assert_public_host(parts.hostname)
    return RepoRef(url=parts.geturl(), host=parts.hostname, provider=_provider(parts.hostname))


def _basic_auth(provider: str, token: str) -> str:
    user = {"github": "x-access-token", "gitlab": "oauth2", "azure": "pat"}.get(provider, "git")
    return "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()


def _scrub(text: str, token: str | None) -> str:
    if token:
        text = text.replace(token, "***")
        text = text.replace(base64.b64encode(token.encode()).decode(), "***")
    return text


def _dir_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            p = Path(root, name)
            if not p.is_symlink():
                total += p.stat().st_size
    return total


COMMIT_FILE = "source-commit"


def clone_repo(url: str, dest: Path, *, branch: str | None = None, token: str | None = None) -> Path:
    """Shallow-clone ``url`` into ``dest`` (which must not exist). Returns ``dest``."""
    settings = get_settings()
    ref = validate_repo_url(url)

    config: list[tuple[str, str]] = [
        ("protocol.allow", "never"),
        ("protocol.https.allow", "always"),
        ("core.symlinks", "false"),
        ("credential.helper", ""),
    ]
    if token:
        config.append(("http.extraHeader", f"Authorization: {_basic_auth(ref.provider, token)}"))
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(dest.parent),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_COUNT": str(len(config)),
    }
    for i, (key, value) in enumerate(config):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value

    cmd = ["git", "clone", "--depth", "1", "--single-branch", "--no-tags", "--quiet"]
    if branch:
        cmd += ["--branch", branch]
    cmd += ["--", ref.url, str(dest)]
    try:
        proc = subprocess.run(  # noqa: S603 — fixed argv, validated URL
            cmd, env=env, capture_output=True, text=True, timeout=settings.clone_timeout_seconds
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(dest, ignore_errors=True)
        raise SourceError(f"Cloning took longer than {settings.clone_timeout_seconds}s") from None
    if proc.returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        lines = [ln for ln in _scrub(proc.stderr, token).strip().splitlines() if ln.strip()]
        detail = lines[-1] if lines else "unknown error"
        if "Authentication failed" in detail or "could not read Username" in detail or "403" in detail:
            detail = "authentication failed or repository not found (check the URL and access token)"
        raise SourceError(f"Could not clone repository: {detail}")

    commit = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], env=env,  # noqa: S603, S607 — fixed argv
                            capture_output=True, text=True, timeout=30).stdout.strip()
    if commit:
        (dest.parent / COMMIT_FILE).write_text(commit)  # which version was scanned; read by the runner
    shutil.rmtree(dest / ".git", ignore_errors=True)  # history isn't needed for scanning
    if _dir_size(dest) > settings.max_repo_mb * 1024 * 1024:
        shutil.rmtree(dest, ignore_errors=True)
        raise SourceError(f"Repository is larger than {settings.max_repo_mb} MB")
    return dest


# --------------------------------------------------------------------------- ZIP uploads
def _safe_member_path(name: str) -> PurePosixPath | None:
    p = PurePosixPath(name.replace("\\", "/"))
    if p.is_absolute() or ".." in p.parts or (p.parts and ":" in p.parts[0]):
        return None
    return p


def extract_zip(zip_path: Path, dest: Path) -> Path:
    """Extract safely into ``dest``. Returns the code root (unwraps a single top folder)."""
    settings = get_settings()
    max_bytes = settings.max_extracted_mb * 1024 * 1024
    dest.mkdir(parents=True, exist_ok=True)
    try:
        zf = zipfile.ZipFile(zip_path)
    except zipfile.BadZipFile:
        raise SourceError("The upload is not a valid ZIP archive") from None
    with zf:
        members = zf.infolist()
        if len(members) > settings.max_zip_entries:
            raise SourceError(f"Archive has more than {settings.max_zip_entries} entries")
        if sum(m.file_size for m in members) > max_bytes:
            raise SourceError(f"Archive expands beyond {settings.max_extracted_mb} MB")
        written = 0
        for m in members:
            rel = _safe_member_path(m.filename)
            if rel is None:
                raise SourceError(f"Unsafe path in archive: {m.filename[:200]}")
            if m.is_dir() or not rel.parts:
                continue
            if stat.S_ISLNK(m.external_attr >> 16):
                continue  # never materialise symlinks from uploads
            target = dest.joinpath(*rel.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(m) as src, open(target, "wb") as out:
                while chunk := src.read(1024 * 1024):
                    written += len(chunk)
                    if written > max_bytes:  # declared sizes can lie
                        raise SourceError(f"Archive expands beyond {settings.max_extracted_mb} MB")
                    out.write(chunk)
    entries = [p for p in dest.iterdir() if p.name not in ("__MACOSX",)]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return dest
