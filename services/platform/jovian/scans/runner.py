"""Executes one scan: status lifecycle, workspace, progress, cancellation, storage."""
import logging
import shutil
import traceback
import uuid
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import update
from sqlalchemy.orm import Session

from jovian.config import get_settings
from jovian.dast.targets import TargetError, check_target
from jovian.db import SessionLocal
from jovian.findings.ingest import ingest_findings
from jovian.models import Finding, Project, Scan, Upload
from jovian.models.enums import Engine, ScanStatus
from jovian.scanners.base import ScanCancelled, ScanContext, ScanTarget, wants_source
from jovian.scanners.registry import get_scanner
from jovian.scans import events
from jovian.scans.retest import judge, same_code, scope_guard
from jovian.scans.secrets import pop_scan_secret, pop_source_token
from jovian.sources import COMMIT_FILE, SourceError, clone_repo, extract_zip
from jovian.threat_model.pipeline import ThreatModelError

log = logging.getLogger(__name__)


def scan_event(scan: Scan) -> dict:
    return {
        "scan_id": str(scan.id),
        "status": scan.status.value,
        "progress": scan.progress,
        "message": scan.status_message,
        "summary": scan.summary,
        "error": scan.error,
    }


def _set_progress(scan_id: uuid.UUID, percent: int, message: str | None) -> None:
    # Own short transaction so the API sees progress while the scan runs.
    with SessionLocal() as db:
        db.execute(
            update(Scan)
            .where(Scan.id == scan_id, Scan.status == ScanStatus.RUNNING)
            .values(progress=percent, status_message=message)
        )
        db.commit()
    events.publish(scan_id, {"scan_id": str(scan_id), "status": "running", "progress": percent, "message": message})


def _cancelled(scan_id: uuid.UUID) -> bool:
    return events.is_cancel_requested(scan_id)


def prepare_source(db: Session, scan: Scan, project: Project, workspace: Path) -> Path:
    """Clone the repo or extract the upload named in ``scan.config["source"]``."""
    src = (scan.config or {}).get("source") or {"type": "repo"}
    kind = src.get("type", "repo")
    if kind == "upload":
        try:
            upload = db.get(Upload, uuid.UUID(str(src.get("upload_id"))))
        except ValueError:
            upload = None
        if upload is None or upload.project_id != scan.project_id:
            raise SourceError("Upload not found for this project")
        return extract_zip(Path(get_settings().upload_dir) / upload.storage_name, workspace / "src")
    if kind == "repo":
        url = src.get("url") or project.repo_url
        if not url:
            raise SourceError("No repository: set the project's repo_url, pass source.url, or upload a ZIP")
        return clone_repo(
            url,
            workspace / "src",
            branch=src.get("branch") or project.default_branch,
            token=pop_source_token(scan.id),
        )
    raise SourceError(f"Unknown source type '{kind}'")


def _source_facts(db: Session, scan: Scan, project: Project, workspace: Path) -> dict | None:
    """Exactly which code was scanned, for the report."""
    src = (scan.config or {}).get("source")
    if not src:
        return None
    if src.get("type") == "upload":
        upload = db.get(Upload, uuid.UUID(str(src["upload_id"])))
        return {"type": "upload", "filename": upload.filename, "sha256": upload.sha256} if upload else None
    commit = workspace / COMMIT_FILE
    return {"type": "repo", "url": src.get("url") or project.repo_url,
            "branch": src.get("branch") or project.default_branch,
            "commit": commit.read_text().strip() if commit.exists() else None}


def execute_scan(scan_id: uuid.UUID | str) -> None:
    scan_id = uuid.UUID(str(scan_id))
    workspace = Path(get_settings().workspace_dir) / str(scan_id)

    with SessionLocal() as db:
        # Claim the scan atomically so a duplicate task delivery can't run it twice.
        claimed = db.execute(
            update(Scan)
            .where(Scan.id == scan_id, Scan.status == ScanStatus.QUEUED)
            .values(status=ScanStatus.RUNNING, started_at=datetime.now(UTC), progress=0, status_message="Starting")
        ).rowcount
        db.commit()
        if not claimed:
            log.info("Scan %s not queued (already handled or cancelled); skipping", scan_id)
            return

        scan = db.get(Scan, scan_id)
        project = db.get(Project, scan.project_id)
        events.publish(scan_id, scan_event(scan))

        try:
            scanner = get_scanner(scan.engine)
            if scanner is None:
                raise RuntimeError(f"No scanner available for engine '{scan.engine.value}'")
            workspace.mkdir(parents=True, exist_ok=True)
            config = dict(scan.config or {})
            if scan.engine == Engine.SCA and project.license_policy:
                config.setdefault("license_policy", project.license_policy)  # project policy, not user input
            target = ScanTarget(
                project_id=str(project.id),
                repo_url=project.repo_url,
                default_branch=project.default_branch,
                target_url=project.target_url,
                config=config,
            )
            ctx = ScanContext(
                scan_id=str(scan_id),
                workspace=workspace,
                _progress=lambda p, m: _set_progress(scan_id, p, m),
                _is_cancelled=lambda: _cancelled(scan_id),
            )
            ctx.check_cancelled()
            if wants_source(scanner, scan.config):
                ctx.progress(2, "Fetching source code")
                target = replace(target, source_path=prepare_source(db, scan, project, workspace))
                ctx.check_cancelled()
            if getattr(scanner, "needs_verified_target", False):
                # Re-check at run time: a domain may have been removed since the scan was queued.
                check_target(db, project.organization_id, (scan.config or {}).get("target", ""))
                headers = pop_scan_secret(scan.id, "auth_headers")
                target = replace(target, auth_headers=headers if isinstance(headers, dict) else None)
            result = scanner.run(target, ctx)
            ctx.check_cancelled()

            db.refresh(scan)
            other_code = scope_guard(db, scan, project)

            def unseen_reason(f: Finding) -> str | None:
                """Why a finding this scan didn't report may still be there; None = it is gone."""
                if result.partial:
                    return "only part of the project was scanned"
                return other_code(f) or (result.keep_open(f) if result.keep_open else None)

            code = _source_facts(db, scan, project, workspace)
            unchanged = same_code(db, (code or {}).get("commit"))
            summary = ingest_findings(db, scan, result.findings, partial=result.partial, keep_open=unseen_reason,
                                      same_code=unchanged)
            scan.summary = summary.as_dict() | ({"warnings": result.warnings} if result.warnings else {})
            verdict = judge(db, scan, unseen_reason, unchanged)
            if verdict:
                scan.summary = scan.summary | {"retest": verdict}
            scan.artifacts = result.artifacts | {"source": code}
            scan.status = ScanStatus.SUCCEEDED
            scan.progress = 100
            scan.status_message = "Completed"
        except ScanCancelled:
            db.rollback()
            scan = db.get(Scan, scan_id)
            scan.status = ScanStatus.CANCELLED
            scan.status_message = "Cancelled"
        except (SourceError, TargetError, ThreatModelError) as e:  # user-fixable: clear message, no stack trace
            db.rollback()
            log.warning("Scan %s source problem: %s", scan_id, e)
            scan = db.get(Scan, scan_id)
            scan.status = ScanStatus.FAILED
            scan.status_message = "Failed"
            scan.error = str(e)[:2000]
        except Exception as e:  # noqa: BLE001 — any scanner failure fails the scan, not the worker
            db.rollback()
            log.error("Scan %s failed: %s\n%s", scan_id, e, traceback.format_exc())
            scan = db.get(Scan, scan_id)
            scan.status = ScanStatus.FAILED
            scan.status_message = "Failed"
            scan.error = f"{type(e).__name__}: {e}"[:2000]
        finally:
            shutil.rmtree(workspace, ignore_errors=True)

        scan.finished_at = datetime.now(UTC)
        db.commit()
        events.publish(scan_id, scan_event(scan))
