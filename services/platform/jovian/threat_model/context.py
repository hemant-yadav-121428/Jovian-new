"""Choose which source files the AI reads, within a size budget, with secrets masked.

Deterministic (no AI) and repeatable: the same repository gives the same selection,
so cached AI answers are reused and results are stable.
"""
import fnmatch
import os
import re
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {
    "node_modules", "bower_components", "vendor", "third_party", "dist", "build", "target", "out",
    ".venv", "venv", "site-packages", "__pycache__", ".git", ".idea", ".vscode", "coverage",
    ".next", ".nuxt", ".angular", "bin", "obj",
}
# Never sent to the AI, whatever they contain.
SECRET_FILES = [".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "id_rsa*",
                "id_ed25519*", "*.crt", "credentials*", "*secret*", "*.tfstate", "*.tfvars", ".npmrc", ".pypirc"]
SAFE_ENV_EXAMPLES = [".env.example", ".env.sample", ".env.template"]
TEXT_EXT = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".kt", ".go", ".rb", ".php", ".cs", ".rs", ".scala", ".swift",
    ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".xml", ".gradle", ".properties", ".tf", ".md",
    ".txt", ".sql", ".graphql", ".proto", ".html", ".vue", ".svelte", ".sh", "",
}

RULES: list[tuple[int, list[str]]] = [
    (100, ["package.json", "requirements*.txt", "pyproject.toml", "pom.xml", "build.gradle*", "go.mod", "Gemfile",
           "composer.json", "*.csproj", "Cargo.toml", "Dockerfile*", "docker-compose*.yml", "compose*.yml",
           "*.tf", "serverless.yml", "nginx*.conf", "openapi*.y*ml", "openapi*.json", "swagger*.y*ml",
           "swagger*.json", "*.proto", "*.graphql"]),
    (90, ["README*", "ARCHITECTURE*", "SECURITY*"]),
    (80, ["settings.py", "config.py", "config.js", "config.ts", "application*.yml", "application*.properties",
          "appsettings*.json", ".env.example", ".env.sample", "*.config.js", "web.config", "routes*.*", "urls.py"]),
    (70, ["main.py", "app.py", "server.js", "server.ts", "main.go", "Program.cs", "manage.py", "wsgi.py", "asgi.py",
          "index.js", "index.ts", "main.ts", "Application.java", "*Application.java"]),
    (60, ["*auth*", "*login*", "*security*", "*session*", "*middleware*", "*token*", "*permission*", "*acl*",
          "*controller*", "*handler*", "*router*", "*routes*", "*views*", "*api*", "*gateway*", "*upload*"]),
    (40, ["*model*", "*schema*", "*entity*", "*repository*", "*dao*", "*client*", "*service*"]),
]
WORKFLOW_GLOB = ".github/workflows/*"

_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|xox[abpr]-[A-Za-z0-9-]{10,})"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),  # JWTs
    re.compile(r"(?i)((?:password|passwd|secret|api[_-]?key|token|private[_-]?key)\s*[:=]\s*['\"]?)([^'\"\s]{8,})"),
    re.compile(r"(?i)(://[^:/\s]+:)([^@/\s]{4,})(@)"),  # credentials in URLs
]


def redact(text: str) -> str:
    for p in _SECRET_PATTERNS:
        if p.groups >= 2:
            text = p.sub(lambda m, p=p: m.group(1) + "[REDACTED]" + (m.group(3) if p.groups >= 3 else ""), text)
        else:
            text = p.sub("[REDACTED]", text)
    return text


def _matches(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(name.lower(), p.lower()) for p in patterns)


def is_secret_file(name: str) -> bool:
    return _matches(name, SECRET_FILES) and not _matches(name, SAFE_ENV_EXAMPLES)


def score(rel: str) -> int:
    name = rel.rsplit("/", 1)[-1]
    if fnmatch.fnmatch(rel, WORKFLOW_GLOB):
        return 100
    best = 10
    for points, patterns in RULES:
        if _matches(name, patterns):
            best = max(best, points)
    depth_penalty = min(rel.count("/"), 5)  # prefer files near the top of the tree
    return best - depth_penalty


@dataclass
class SourceContext:
    tree: list[str]
    files: dict[str, str]  # path -> (redacted, possibly truncated) content
    skipped_secret_files: int
    total_files: int


def collect(root: Path, *, budget_chars: int = 120_000, per_file_chars: int = 6_000,
            max_file_bytes: int = 200_000, tree_limit: int = 400) -> SourceContext:
    candidates: list[tuple[int, str]] = []
    tree: list[str] = []
    secret_files = total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            path = Path(dirpath, name)
            rel = path.relative_to(root).as_posix()
            total += 1
            if len(tree) < tree_limit:
                tree.append(rel)
            if is_secret_file(name):
                secret_files += 1
                continue
            if (path.suffix.lower() not in TEXT_EXT and not _matches(name, SAFE_ENV_EXAMPLES)) or path.is_symlink():
                continue
            if name.endswith((".min.js", ".map", ".lock")) or name in ("package-lock.json", "yarn.lock"):
                continue
            try:
                if path.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            candidates.append((score(rel), rel))
    # .github/workflows is skipped by the hidden-dir rule above; add it explicitly.
    wf = root / ".github" / "workflows"
    if wf.is_dir():
        for p in sorted(wf.glob("*.y*ml")):
            candidates.append((100, p.relative_to(root).as_posix()))

    candidates.sort(key=lambda c: (-c[0], c[1]))
    files: dict[str, str] = {}
    used = 0
    for _, rel in candidates:
        if used >= budget_chars:
            break
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "\x00" in text[:1000]:
            continue  # binary
        text = redact(text)
        if len(text) > per_file_chars:
            text = text[:per_file_chars] + "\n... [truncated]"
        text = text[: max(0, budget_chars - used)]
        files[rel] = text
        used += len(text)
    return SourceContext(tree=tree, files=files, skipped_secret_files=secret_files, total_files=total)
