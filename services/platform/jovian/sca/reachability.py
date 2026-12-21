"""Import-level reachability: is a vulnerable package actually imported by the project's own code?

We can't do call-graph analysis here, but we can answer a cheaper question: does any first-party source
file import this package? "imported" is a useful signal. "not_imported" is NOT the same as unused: an
indirect package is loaded by the package that depends on it (Express runs qs and send), so for those it
says nothing beyond "indirect". It only means something for a direct dependency your code never imports.

- npm (JavaScript/TypeScript): ``require('pkg')`` / ``import … from 'pkg'`` / ``import 'pkg'`` — the import
  name equals the package name, so a miss is a confident "not imported".
- Other ecosystems: the import name often differs from the package name (PyYAML→yaml, Go module paths), so
  we only confirm a hit; a miss stays "unknown" rather than a false "not imported".

Third-party code (node_modules, vendor) is skipped so we measure the project's own usage.
"""
from __future__ import annotations

import re
from pathlib import Path

# Ecosystems where the import name reliably equals the package name, so "not found" means "not imported".
_CONFIDENT = {"npm", "yarn", "pnpm"}
_JS_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
_SKIP_DIRS = {"node_modules", "vendor", "bower_components", ".git", "dist", "build", "__pycache__",
              ".venv", "venv", "site-packages", "third_party", "third-party"}
_MAX_FILES = 6000
_MAX_BYTES = 1_500_000

REACHABLE = "imported"
NOT_REACHABLE = "not_imported"
UNKNOWN = "unknown"


def _js_pattern(pkg: str) -> re.Pattern:
    # Matches require('pkg'), from 'pkg', import 'pkg', import('pkg'); allows a subpath (pkg/sub).
    p = re.escape(pkg)
    return re.compile(rf"""(?:require\(\s*|from\s+|import\s+|import\(\s*)['"]{p}(?:/[^'"]*)?['"]""")


def _py_pattern(pkg: str) -> re.Pattern:
    # Best effort for Python: import pkg / from pkg import. Package name may differ from the import name.
    p = re.escape(pkg.replace("-", "_"))
    return re.compile(rf"""^\s*(?:import\s+{p}(?:[.\s,]|$)|from\s+{p}(?:[.\s]|$))""", re.M)


def _iter_source_files(root: Path):
    count = 0
    for path in root.rglob("*"):
        if count >= _MAX_FILES:
            return
        if path.is_dir():
            continue
        if any(part in _SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() in _JS_EXT or path.suffix.lower() == ".py":
            count += 1
            yield path


def scan_imports(root: Path) -> dict[str, str]:
    """Read the source tree once. Returns the concatenated JS text and Python text to match against."""
    js, py = [], []
    truncated = False
    for n, path in enumerate(_iter_source_files(root), 1):
        truncated = truncated or n >= _MAX_FILES
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            truncated = truncated or len(text) > _MAX_BYTES
            text = text[:_MAX_BYTES]
        except OSError:
            truncated = True
            continue
        (js if path.suffix.lower() in _JS_EXT else py).append(text)
    # Code we didn't read could hold the import, so a miss is then "unknown", not "not imported".
    return {"js": "\n".join(js), "py": "\n".join(py), "truncated": "yes" if truncated else ""}


def reachability(ecosystem: str, package: str, corpus: dict[str, str]) -> str:
    """"imported" / "not_imported" / "unknown" for one package, given the pre-read source corpus."""
    eco = (ecosystem or "").lower()
    if eco in _CONFIDENT:
        found = _js_pattern(package).search(corpus.get("js", "")) is not None
        if found:
            return REACHABLE
        return UNKNOWN if corpus.get("truncated") else NOT_REACHABLE
    if eco in ("pip", "pipenv", "poetry", "python-pkg"):
        found = _py_pattern(package).search(corpus.get("py", "")) is not None
        return REACHABLE if found else UNKNOWN  # Python import name may differ; don't claim "not imported"
    return UNKNOWN


def annotate(findings, source_root: Path) -> dict[str, int]:
    """Set ``extra['reachable']`` on each package finding. Returns a count per outcome."""
    corpus = scan_imports(source_root)
    counts = {REACHABLE: 0, NOT_REACHABLE: 0, UNKNOWN: 0}
    cache: dict[tuple[str, str], str] = {}
    for f in findings:
        loc = f.location or {}
        if loc.get("kind") != "package":
            continue
        key = ((loc.get("ecosystem") or "").lower(), loc.get("name") or "")
        if key not in cache:
            cache[key] = reachability(key[0], key[1], corpus)
        f.extra["reachable"] = cache[key]
        counts[cache[key]] += 1
    return counts
