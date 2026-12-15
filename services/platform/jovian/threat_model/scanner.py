"""Threat-model engine: code -> architecture model (versioned, editable) -> STRIDE threats as findings.

Config:
- (default) build a new model from the code, then generate threats. The new model is saved
  as the next version; ids from the previous version are reused where possible.
- ``model_version``: generate threats from an existing (e.g. user-edited) version; no code needed.
Needs the AI gateway (JOVIAN_AI_API_KEY).
"""
import logging
import uuid
from collections import Counter

from sqlalchemy import func, select

from jovian.config import get_settings
from jovian.db import SessionLocal
from jovian.models import ThreatModel
from jovian.models.enums import Engine, Severity
from jovian.scanners.base import FindingData, ScanContext, ScanResult, ScanTarget
from jovian.threat_model.context import collect
from jovian.threat_model.diagram import to_mermaid
from jovian.threat_model.pipeline import PROMPT_VERSION, ThreatModelError, extract_architecture, generate_threats
from jovian.threat_model.schema import STRIDE, ArchitectureModel, Threat

log = logging.getLogger(__name__)

_LEVEL = {"low": 1, "medium": 2, "high": 3}


def risk_severity(likelihood: str, impact: str) -> Severity:
    score = _LEVEL[likelihood] * _LEVEL[impact]
    if score >= 9:
        return Severity.CRITICAL
    if score >= 6:
        return Severity.HIGH
    if score >= 3:
        return Severity.MEDIUM
    return Severity.LOW


def threat_to_finding(t: Threat, model: ArchitectureModel, version: int) -> FindingData:
    names = {c.id: c.name for c in model.components} | {f.id: f.label for f in model.flows}
    elements = sorted(t.elements)
    return FindingData(
        rule_id=f"tm.{t.threat_type}",
        identity_key=f"tm.{t.threat_type}",  # + elements (location) = stable identity across runs
        title=t.title,
        severity=risk_severity(t.likelihood, t.impact),
        description=t.description,
        cwe=[t.cwe],
        location={"kind": "component", "name": ",".join(elements)},
        remediation="\n".join(f"- {m}" for m in t.mitigations) or None,
        extra={
            "stride": STRIDE[t.stride],
            "threat_type": t.threat_type,
            "elements": [{"id": e, "name": names.get(e, e)} for e in elements],
            "likelihood": t.likelihood,
            "impact": t.impact,
            "model_version": version,
        },
    )


def latest_version(db, project_id: uuid.UUID) -> ThreatModel | None:
    return db.scalar(
        select(ThreatModel).where(ThreatModel.project_id == project_id).order_by(ThreatModel.version.desc()).limit(1)
    )


def save_version(db, project_id: uuid.UUID, model: ArchitectureModel, *, source: str, scan_id=None,
                 user_id=None, note: str | None = None) -> ThreatModel:
    current = db.scalar(select(func.max(ThreatModel.version)).where(ThreatModel.project_id == project_id))
    next_version = (current or 0) + 1
    row = ThreatModel(project_id=project_id, version=next_version, source=source, model=model.model_dump(),
                      scan_id=scan_id, created_by_id=user_id, note=note)
    db.add(row)
    db.flush()
    return row


class ThreatModelScanner:
    engine = Engine.THREAT_MODEL
    needs_source = True

    def wants_source(self, config: dict) -> bool:
        return not config.get("model_version")

    def run(self, target: ScanTarget, ctx: ScanContext) -> ScanResult:
        from jovian.ai.providers import get_gateway

        gateway = get_gateway()
        project_id = uuid.UUID(target.project_id)
        cfg = target.config
        artifacts: dict = {"prompt_version": PROMPT_VERSION}

        with SessionLocal() as db:
            if cfg.get("model_version"):
                row = db.scalar(select(ThreatModel).where(ThreatModel.project_id == project_id,
                                                          ThreatModel.version == int(cfg["model_version"])))
                if row is None:
                    raise ThreatModelError(f"Model version {cfg['model_version']} not found")
                model = ArchitectureModel.model_validate(row.model)
                version = row.version
                artifacts["model_source"] = f"existing version {version} ({row.source})"
            else:
                previous_row = latest_version(db, project_id)
                previous = ArchitectureModel.model_validate(previous_row.model) if previous_row else None
                ctx.progress(10, "Selecting key files")
                source = collect(target.source_path)
                artifacts.update(files_read=len(source.files), files_total=source.total_files,
                                 secret_files_skipped=source.skipped_secret_files)
                model = extract_architecture(
                    gateway, source, previous=previous, scan_id=ctx.scan_id,
                    progress=lambda msg: ctx.progress(25, msg),
                )
                ctx.check_cancelled()
                row = save_version(db, project_id, model, source="ai", scan_id=uuid.UUID(ctx.scan_id),
                                   note="Extracted from code")
                db.commit()
                version = row.version
                artifacts["model_source"] = "extracted from code"

        ctx.progress(60, "Identifying threats (STRIDE)")
        threats, dropped = generate_threats(gateway, model, scan_id=ctx.scan_id)
        findings = [threat_to_finding(t, model, version) for t in threats]
        artifacts.update(
            model_version=version,
            components=len(model.components),
            flows=len(model.flows),
            boundaries=len(model.boundaries),
            threats=len(threats),
            threats_dropped_invalid=dropped,
            by_stride=dict(Counter(STRIDE[t.stride] for t in threats)),
            diagram_mermaid=to_mermaid(model),
        )
        ctx.progress(95, "Saving results")
        return ScanResult(findings=findings, artifacts=artifacts)


def threat_model_available() -> bool:
    return bool(get_settings().ai_api_key)
