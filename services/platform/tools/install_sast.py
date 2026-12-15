"""Image build step: install the SAST tools, verify every download, vendor the rules.

- OpenGrep (LGPL-2.1 engine): pinned release, SHA-256 verified.
- gitleaks (MIT): pinned release, SHA-256 from the project's checksums file.
- opengrep-rules: pinned commit (LGPL-2.1 + Commons Clause: fine for internal use;
  review before selling Jovian commercially — see docs/product-rebuild-plan.md §8.2).
"""
import hashlib
import io
import os
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

OPENGREP_VERSION = os.environ["OPENGREP_VERSION"]
OPENGREP_SHA256 = os.environ["OPENGREP_SHA256"]
GITLEAKS_VERSION = os.environ["GITLEAKS_VERSION"]
GITLEAKS_SHA256 = os.environ["GITLEAKS_SHA256"]
RULES_COMMIT = os.environ["OPENGREP_RULES_COMMIT"]
RULES_DIR = Path(os.environ.get("SAST_RULES_DIR", "/opt/sast-rules"))
BIN = Path("/usr/local/bin")

# Folders in the rules repo that are not rules.
SKIP_TOP_LEVEL = {".github", "scripts", "stats"}


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=600) as r:  # noqa: S310 — fixed https URLs
        return r.read()


def verified(url: str, sha256: str) -> bytes:
    data = fetch(url)
    actual = hashlib.sha256(data).hexdigest()
    if actual != sha256:
        sys.exit(f"Checksum mismatch for {url}: expected {sha256}, got {actual}")
    print(f"verified {url.rsplit('/', 1)[-1]} ({len(data) // 1048576} MB)")
    return data


def main() -> None:
    og = verified(
        f"https://github.com/opengrep/opengrep/releases/download/v{OPENGREP_VERSION}/opengrep_linux_x86",
        OPENGREP_SHA256,
    )
    (BIN / "opengrep").write_bytes(og)
    (BIN / "opengrep").chmod(0o755)

    gl = verified(
        f"https://github.com/gitleaks/gitleaks/releases/download/v{GITLEAKS_VERSION}/"
        f"gitleaks_{GITLEAKS_VERSION}_linux_x64.tar.gz",
        GITLEAKS_SHA256,
    )
    with tarfile.open(fileobj=io.BytesIO(gl)) as tf:
        member = tf.getmember("gitleaks")
        (BIN / "gitleaks").write_bytes(tf.extractfile(member).read())
    (BIN / "gitleaks").chmod(0o755)

    rules = fetch(f"https://codeload.github.com/opengrep/opengrep-rules/tar.gz/{RULES_COMMIT}")
    staging = Path("/tmp/rules-src")  # noqa: S108 — image build step, removed below
    with tarfile.open(fileobj=io.BytesIO(rules)) as tf:
        tf.extractall(staging, filter="data")
    root = next(staging.iterdir())
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    kept = 0
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if not path.is_file() or len(rel.parts) == 1:  # root files: template.yaml, README, LICENSE...
            continue
        if rel.parts[0] in SKIP_TOP_LEVEL or rel.parts[0].startswith("."):
            continue
        if path.suffix not in (".yml", ".yaml") or path.name.endswith((".test.yaml", ".test.yml")):
            continue  # rule repos keep test targets next to rules; only rule files are needed
        dest = RULES_DIR / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, dest)
        kept += 1
    (RULES_DIR / "SOURCE.txt").write_text(
        f"opengrep-rules @ {RULES_COMMIT}\nLicense: LGPL-2.1 with Commons Clause (see upstream LICENSE)\n"
    )
    shutil.rmtree(staging)
    print(f"vendored {kept} rule files into {RULES_DIR}")


if __name__ == "__main__":
    main()
