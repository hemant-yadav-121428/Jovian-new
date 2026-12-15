"""Executes one scan: status lifecycle, workspace, progress, cancellation, storage."""
import logging
import shutil
import traceback
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import update

from jovian.config import get_settings
from jovian.db import SessionLocal
from jovian.findings.ingest import ingest_findings
from jovian.models import Project, Scan
from jovian.models.enums import ScanStatus
from jovian.scanners.base import ScanCancelled, ScanContext, ScanTarget
from jovian.scanners.registry import get_scanner
from jovian.scans import events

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
            target = ScanTarget(
                project_id=str(project.id),
                repo_url=project.repo_url,
                default_branch=project.default_branch,
                target_url=project.target_url,
                config=dict(scan.config or {}),
            )
            ctx = ScanContext(
                scan_id=str(scan_id),
                workspace=workspace,
                _progress=lambda p, m: _set_progress(scan_id, p, m),
                _is_cancelled=lambda: _cancelled(scan_id),
            )
            ctx.check_cancelled()
            result = scanner.run(target, ctx)
            ctx.check_cancelled()

            db.refresh(scan)
            summary = ingest_findings(db, scan, result.findings, partial=result.partial)
            scan.summary = summary.as_dict()
            scan.artifacts = result.artifacts
            scan.status = ScanStatus.SUCCEEDED
            scan.progress = 100
            scan.status_message = "Completed"
        except ScanCancelled:
            db.rollback()
            scan = db.get(Scan, scan_id)
            scan.status = ScanStatus.CANCELLED
            scan.status_message = "Cancelled"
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
