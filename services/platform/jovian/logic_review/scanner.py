"""Logic-flaw review engine: AI reads the code (guided by the threat model) for the bugs scanners miss.

Findings are marked ``suspected`` — leads for a human to confirm, because the pass reasons about intent
rather than matching a pattern. Needs the AI gateway (JOVIAN_AI_API_KEY).
"""
from __future__ import annotations

import logging
import uuid
from pathlib import Path

from sqlalchemy import select

from jovian.config import get_settings
from jovian.db import SessionLocal
from jovian.logic_review.pipeline import PROMPT_VERSION, locate, review_code
from jovian.logic_review.schema import LogicFlaw
from jovian.models import Finding
from jovian.models.enums import ACTIVE_FINDING_STATUSES, Engine, Severity
from jovian.scanners.base import FindingData, ScanContext, ScanResult, ScanTarget
from jovian.threat_model.context import collect
from jovian.threat_model.schema import CATALOGUE as THREATS

log = logging.getLogger(__name__)

# Threat types worth feeding to the review as hints (logic/access control, not injection). Ids from the
# threat catalogue; a test checks they all exist there.
RELEVANT_THREATS = {
    "broken-access-control", "insecure-direct-object-reference", "mass-assignment", "privilege-escalation",
    "cross-site-request-forgery", "open-redirect", "missing-authentication", "weak-authentication",
    "session-hijacking", "missing-rate-limiting", "sensitive-data-exposure",
}


def flaw_to_finding(flaw: LogicFlaw) -> FindingData:
    return FindingData(
        rule_id=f"logic.{flaw.flaw_type}",
        identity_key=f"logic.{flaw.flaw_type}",  # + file (location) = stable identity across runs
        title=flaw.title[:500],
        severity=Severity(flaw.severity),
        description=flaw.rationale,
        cwe=[flaw.cwe],
        location={"kind": "file", "path": flaw.file, "line_start": flaw.line, "line_end": flaw.line},
        evidence=flaw.evidence or None,
        remediation=flaw.fix or None,
        snippet=flaw.code_line,  # identity: the real code line, not the model's wording, which varies per run
        extra={
            "suspected": True,  # AI-reasoned, not proven: a lead to confirm
            "review": "ai-logic",
            "flaw_type": flaw.flaw_type,
            "flaw_label": flaw.label,
            "confidence": flaw.confidence,
            "threat_type": flaw.threat_type if flaw.threat_type in THREATS else None,
            "code_line": flaw.code_line,
        },
    )


def _threat_summaries(db, project_id: uuid.UUID) -> list[str]:
    """Open threats of the relevant kinds. Threats are stored as findings, not inside the model."""
    rows = db.scalars(select(Finding).where(
        Finding.project_id == project_id, Finding.engine == Engine.THREAT_MODEL,
        Finding.status.in_(ACTIVE_FINDING_STATUSES)).order_by(Finding.rule_id, Finding.title))
    return [f"{r.extra['threat_type']}: {r.title}" for r in rows
            if (r.extra or {}).get("threat_type") in RELEVANT_THREATS]


def _still_there(root: Path, files: dict[str, str]):
    """An AI review doesn't mention everything every time, so "not mentioned" isn't "fixed". Keep a finding
    open for as long as the line of code it points at is still in the file."""
    def keep(row: Finding) -> str | None:
        name, line = (row.location or {}).get("path") or "", (row.extra or {}).get("code_line")
        path = (root / name).resolve()
        if not line or not path.is_relative_to(root.resolve()) or not path.is_file():
            return None
        # ``files`` has secrets masked, exactly as the AI quoted them; the file on disk covers what wasn't sent.
        texts = [files.get(name, ""), path.read_text(encoding="utf-8", errors="replace")]
        if any(locate(line, text) is not None for text in texts):
            return "the line of code it points at is still there"
        return None
    return keep


class LogicReviewScanner:
    engine = Engine.LOGIC
    needs_source = True

    def run(self, target: ScanTarget, ctx: ScanContext) -> ScanResult:
        from jovian.ai.providers import get_gateway

        gateway = get_gateway()
        project_id = uuid.UUID(target.project_id)

        ctx.progress(10, "Selecting code to review")
        source = collect(target.source_path)
        with SessionLocal() as db:
            threat_summaries = _threat_summaries(db, project_id)

        ctx.progress(25, "Reviewing code for logic and access-control flaws")
        flaws, dropped = review_code(
            gateway, source, threat_summaries=threat_summaries, scan_id=ctx.scan_id,
            progress=lambda msg: ctx.progress(40, msg),
        )
        ctx.check_cancelled()

        findings = [flaw_to_finding(f) for f in flaws]
        artifacts = {
            "engine": "ai-logic-review",
            "prompt_version": PROMPT_VERSION,
            "files_read": len(source.files),
            "files_total": source.total_files,
            "secret_files_skipped": source.skipped_secret_files,
            "flaws": len(findings),
            "flaws_dropped_invalid": dropped,
            "threat_hints_used": len(threat_summaries),
        }
        ctx.progress(95, "Saving results")
        return ScanResult(findings=findings, artifacts=artifacts,
                          keep_open=_still_there(target.source_path, source.files))


def logic_review_available() -> bool:
    return bool(get_settings().ai_api_key)
