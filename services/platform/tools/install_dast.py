"""Image build step: install nuclei and its templates, both checksum-verified.

- nuclei (MIT): pinned release binary.
- nuclei-templates (MIT): pinned tag; HTTP templates only (DAST scans web apps).
Templates never auto-update at scan time, so results are reproducible per image.
"""
import hashlib
import io
import os
import shutil
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

NUCLEI_VERSION = os.environ["NUCLEI_VERSION"]
NUCLEI_SHA256 = os.environ["NUCLEI_SHA256"]
TEMPLATES_VERSION = os.environ["NUCLEI_TEMPLATES_VERSION"]
TEMPLATES_SHA256 = os.environ["NUCLEI_TEMPLATES_SHA256"]
TEMPLATES_DIR = Path(os.environ.get("NUCLEI_TEMPLATES_DIR", "/opt/nuclei-templates"))


def verified(url: str, sha256: str) -> bytes:
    with urllib.request.urlopen(url, timeout=600) as r:  # noqa: S310 — fixed https URLs
        data = r.read()
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        sys.exit(f"Checksum mismatch for {url}: expected {sha256}, got {actual}")
    print(f"verified {url.rsplit('/', 1)[-1]} ({len(data) // 1048576} MB)")
    return data


def main() -> None:
    zipped = verified(
        f"https://github.com/projectdiscovery/nuclei/releases/download/v{NUCLEI_VERSION}/"
        f"nuclei_{NUCLEI_VERSION}_linux_amd64.zip",
        NUCLEI_SHA256,
    )
    with zipfile.ZipFile(io.BytesIO(zipped)) as zf:
        Path("/usr/local/bin/nuclei").write_bytes(zf.read("nuclei"))
    Path("/usr/local/bin/nuclei").chmod(0o755)

    tgz = verified(
        f"https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v{TEMPLATES_VERSION}.tar.gz",
        TEMPLATES_SHA256,
    )
    staging = Path("/tmp/nuclei-templates-src")  # noqa: S108 — build step, removed below
    with tarfile.open(fileobj=io.BytesIO(tgz)) as tf:
        tf.extractall(staging, filter="data")
    root = next(staging.iterdir())
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copytree(root / "http", TEMPLATES_DIR / "http")
    for name in ("LICENSE.md", ".nuclei-ignore"):
        if (root / name).exists():
            shutil.copy(root / name, TEMPLATES_DIR / name)
    (TEMPLATES_DIR / "VERSION.txt").write_text(f"nuclei-templates v{TEMPLATES_VERSION} (MIT)\n")
    shutil.rmtree(staging)
    count = sum(1 for _ in (TEMPLATES_DIR / "http").rglob("*.yaml"))
    print(f"installed {count} HTTP templates into {TEMPLATES_DIR}")


if __name__ == "__main__":
    main()
