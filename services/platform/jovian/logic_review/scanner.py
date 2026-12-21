"""Logic-flaw review engine: AI reads the code (guided by the threat model) for the bugs scanners miss.

Findings are marked ``suspected`` — leads for a human to confirm, because the pass reasons about intent
rather than matching a pattern. Needs the AI gateway (JOVIAN_AI_API_KEY).
"""
from __future__ import annotations

import logging
import uuid

from jovian.config import get_settings
from jovian.db import SessionLocal
from jovian.logic_review.pipeline import PROMPT_VERSION, review_code
from jovian.logic_review.schema import LogicFlaw
from jovian.models.enums import Engine, Severity
from jovian.scanners.base import FindingData, ScanContext, ScanResult, ScanTarget
from jovian.threat_model.context import collect
from jovian.threat_model.scanner import latest_version

log = logging.getLogger(__name__)

# Threat-model threat_types worth feeding to the review as hints (logic/access-control, not injection).
_RELEVANT_THREATS = {
    "broken-access-control", "insecure-direct-object-reference", "mass-assignment",
    "cross-site-request-forgery", "open-redirect", "privilege-escalation", "broken-authentication",
    "session-hijacking", "weak-password-storage", "sensitive-data-exposure", "business-logic",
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
        snippet=flaw.evidence or flaw.title,  # keep identity stable when line numbers shift
        extra={
            "suspected": True,  # AI-reasoned, not proven: a lead to confirm
            "review": "ai-logic",
            "flaw_type": flaw.flaw_type,
            "flaw_label": flaw.label,
            "confidence": flaw.confidence,
            "threat_type": flaw.threat_type,
        },
    )


def _threat_summaries(db, project_id: uuid.UUID) -> list[str]:
    row = latest_version(db, project_id)
    if row is None:
        return []
    summaries = []
    for t in (row.model or {}).get("threats", []):  # models may not carry threats; guard anyway
        if t.get("threat_type") in _RELEVANT_THREATS:
            summaries.append(f"{t.get('threat_type')}: {t.get('title', '')}")
    return summaries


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
        return ScanResult(findings=findings, artifacts=artifacts)


def logic_review_available() -> bool:
    return bool(get_settings().ai_api_key)
