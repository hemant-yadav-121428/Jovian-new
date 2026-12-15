import io
import socket
import stat
import zipfile

import pytest

from jovian.config import get_settings
from jovian.sources import SourceError, _basic_auth, _scrub, clone_repo, extract_zip, validate_repo_url


def _zip(files: dict[str, bytes], symlinks: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
        for name, target in (symlinks or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, target)
    return buf.getvalue()


def _write(tmp_path, data: bytes):
    p = tmp_path / "in.zip"
    p.write_bytes(data)
    return p


def _network_available() -> bool:
    try:
        socket.getaddrinfo("github.com", 443)
        return True
    except OSError:
        return False


# --------------------------------------------------------------------------- repo URLs
@pytest.mark.parametrize(
    "url, message",
    [
        ("http://github.com/a/b", "https"),
        ("git@github.com:a/b.git", "https"),
        ("file:///etc/passwd", "https"),
        ("https://user:pw@github.com/a/b", "credentials"),
        ("https://github.com:8443/a/b", "port"),
        ("https://127.0.0.1/a/b", "non-public"),
        ("https://localhost/a/b", "non-public"),
        ("https://10.1.2.3/a/b", "non-public"),
        ("https://169.254.169.254/latest/meta-data", "non-public"),
        # Docker-internal service name: private IP inside compose, unresolvable elsewhere (CI). Refused either way.
        ("https://postgres/a/b", "non-public|Cannot resolve"),
    ],
)
def test_unsafe_repo_urls_rejected(url, message):
    with pytest.raises(SourceError, match=message):
        validate_repo_url(url)


@pytest.mark.skipif(not _network_available(), reason="needs DNS")
def test_public_repo_url_accepted_and_provider_detected():
    assert validate_repo_url("https://github.com/aquasecurity/trivy").provider == "github"
    assert validate_repo_url("https://gitlab.com/gitlab-org/gitlab").provider == "gitlab"
    assert validate_repo_url("https://dev.azure.com/org/project/_git/repo").provider == "azure"


def test_private_hosts_allowed_only_when_configured(monkeypatch):
    monkeypatch.setattr(get_settings(), "allow_private_source_hosts", True)
    assert validate_repo_url("https://127.0.0.1/a/b").host == "127.0.0.1"


def test_tokens_are_scrubbed_from_messages():
    header = _basic_auth("github", "s3cr3t-token")
    assert "s3cr3t-token" not in header
    msg = f"fatal: could not access with s3cr3t-token / {header.split(' ', 1)[1]}"
    scrubbed = _scrub(msg, "s3cr3t-token")
    assert "s3cr3t" not in scrubbed


@pytest.mark.skipif(not _network_available(), reason="needs network")
def test_failed_clone_never_leaks_token(tmp_path):
    with pytest.raises(SourceError) as err:
        clone_repo("https://github.com/jovian-nonexistent-org-zz9/none", tmp_path / "src", token="tok-SECRET-123")
    assert "SECRET" not in str(err.value)
    assert not (tmp_path / "src").exists()


# --------------------------------------------------------------------------- ZIP extraction
def test_zip_extracts_and_unwraps_single_top_folder(tmp_path):
    root = extract_zip(_write(tmp_path, _zip({"app-main/requirements.txt": b"django==2.2\n",
                                              "app-main/src/a.py": b"x=1"})), tmp_path / "out")
    assert root.name == "app-main"
    assert (root / "requirements.txt").read_text() == "django==2.2\n"


@pytest.mark.parametrize("name", ["../evil.txt", "a/../../evil.txt", "/etc/evil", "C:/evil.txt"])
def test_zip_slip_rejected(tmp_path, name):
    with pytest.raises(SourceError, match="Unsafe path"):
        extract_zip(_write(tmp_path, _zip({name: b"x"})), tmp_path / "out")
    assert not (tmp_path / "evil.txt").exists()


def test_zip_symlinks_are_not_created(tmp_path):
    root = extract_zip(_write(tmp_path, _zip({"a.txt": b"ok"}, {"link": "/etc/passwd"})), tmp_path / "out")
    assert (root / "a.txt").exists()
    assert not (root / "link").exists()


def test_zip_entry_and_size_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "max_zip_entries", 3)
    with pytest.raises(SourceError, match="entries"):
        extract_zip(_write(tmp_path, _zip({f"f{i}": b"x" for i in range(5)})), tmp_path / "o1")

    monkeypatch.setattr(get_settings(), "max_zip_entries", 50_000)
    monkeypatch.setattr(get_settings(), "max_extracted_mb", 1)
    bomb = _zip({"big.bin": b"0" * (3 * 1024 * 1024)})  # compresses tiny, expands to 3 MB
    assert len(bomb) < 100_000
    with pytest.raises(SourceError, match="expands beyond"):
        extract_zip(_write(tmp_path, bomb), tmp_path / "o2")


def test_not_a_zip(tmp_path):
    with pytest.raises(SourceError, match="not a valid ZIP"):
        extract_zip(_write(tmp_path, b"definitely not a zip"), tmp_path / "out")
