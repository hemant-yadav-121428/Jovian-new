"""The scanner plugin interface.

Every engine (SAST, SCA, DAST, threat model) implements ``Scanner.run`` and
returns findings in one shared shape. The runner handles status, progress,
workspaces, cancellation, dedupe and storage — scanners only scan.
"""
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from jovian.models.enums import Engine, Severity


class ScanCancelled(Exception):
    """Raised by a scanner (via ``ctx.check_cancelled``) to stop early."""


@dataclass(frozen=True)
class ScanTarget:
    project_id: str
    repo_url: str | None
    default_branch: str | None
    target_url: str | None
    config: dict[str, Any]
    # Checked-out code for scanners with ``needs_source = True`` (prepared by the runner).
    source_path: Path | None = None
    # DAST auth headers for this run only (from the one-time secret store; never persisted).
    auth_headers: dict[str, str] | None = None


@dataclass
class ScanContext:
    scan_id: str
    workspace: Path  # private to this scan, deleted afterwards
    _progress: Callable[[int, str | None], None]
    _is_cancelled: Callable[[], bool]

    def progress(self, percent: int, message: str | None = None) -> None:
        self._progress(max(0, min(100, int(percent))), message)

    def check_cancelled(self) -> None:
        if self._is_cancelled():
            raise ScanCancelled()


@dataclass
class FindingData:
    """A finding as produced by a scanner, before dedupe/storage."""

    rule_id: str
    title: str
    severity: Severity
    location: dict[str, Any]
    description: str | None = None
    cvss: float | None = None
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    evidence: str | None = None
    remediation: str | None = None
    # Code (or response) excerpt used to keep the fingerprint stable when line numbers shift.
    snippet: str | None = None
    # Overrides rule_id in the fingerprint when the displayed rule can vary between scans.
    identity_key: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    findings: list[FindingData]
    artifacts: dict[str, Any] = field(default_factory=dict)
    # A partial scan (e.g. only changed files) must not mark unseen findings as fixed.
    partial: bool = False
    # Called with each open finding this scan did not report. Returns why this scan couldn't have confirmed it
    # is gone (e.g. a passive website scan never tests for injection), so it stays open; None = it is gone.
    keep_open: Callable[[Any], str | None] | None = None
    # Things the user should know about the run (shown next to the scan), e.g. "the session was not logged in".
    warnings: list[str] = field(default_factory=list)


class Scanner(Protocol):
    engine: Engine
    # True if the runner must clone the repo / extract the upload before run().
    needs_source: bool

    def run(self, target: ScanTarget, ctx: ScanContext) -> ScanResult: ...


def wants_source(scanner: object, config: dict) -> bool:
    """Whether this scan needs code fetched. Scanners may decide per config (``wants_source``)."""
    if hasattr(scanner, "wants_source"):
        return bool(scanner.wants_source(config or {}))
    return bool(getattr(scanner, "needs_source", False))
