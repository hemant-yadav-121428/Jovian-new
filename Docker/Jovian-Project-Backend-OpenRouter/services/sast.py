from http.client import HTTPException
import os
from pathlib import Path
import traceback
from typing import List
from SAST.code_analyzer import CodeAnalyzer
from utils.config import Config
from mongomodels import Info, InfoStatusEnum, InfoScan, Actor, SASTReport
from utils.mongo import get_mongo_collection
import shutil
import uuid
from datetime import datetime, timezone, timedelta

def update_info_status(info_id: str, status: InfoStatusEnum):
    """Update Info.status in MongoDB."""
    try:
        info = Info.objects(id=str(info_id)).first()
        if info:
            info.status = status
            info.save()
            Config.logger.info(f"Updated Info {info_id} status to '{status}'")
    except Exception as e:
        Config.logger.error(f"Failed to update Info status to '{status}': {str(e)}")


def save_vulnerability_report(info_id: str, actor_id: str, reports_array: list) -> str:
    try:
        # Defensive: ensure info_id and actor_id exist as documents
        info_doc = Info.objects(id=str(info_id)).first()
        actor_doc = Actor.objects(id=str(actor_id)).first()
        if not info_doc or not actor_doc:
            raise ValueError("Invalid info_id or actor_id for SASTReport")

        # Defensive: sanitize reports_array for unknown values
        def sanitize_report(report):
            # If it's a pydantic model, convert to dict
            if hasattr(report, "model_dump"):
                report = report.model_dump()
            # Remove/replace unknown values
            for key in report:
                if report[key] in ["N/A", None, ""]:
                    report[key] = "N/A"
                # If it's a dict, recursively sanitize
                if isinstance(report[key], dict):
                    for k in report[key]:
                        if report[key][k] in ["N/A", None, ""]:
                            report[key][k] = "N/A"
            return report

        sanitized_reports = [sanitize_report(r) for r in reports_array]

        sast_report = SASTReport(
            id=str(uuid.uuid4()),
            info_id=info_id,      # Pass string ID, not document
            actor_id=actor_id,    # Pass string ID, not document
            reports=sanitized_reports,
            created_on=datetime.now(timezone.utc)
        )
        sast_report.save()
        Config.logger.info(f"Inserted SASTReport ID: {sast_report.id}")
        return sast_report.id
    except Exception as e:
        Config.logger.error(f"Error storing the SAST report in Mongo: {str(e)}")
        Config.logger.error(f"Stack trace: {traceback.format_exc()}")
        raise


def analyze_files(selected_files: List[str], codebase_path: Path, actor_id: str, info_scan_id: str):
    """
    Analyze multiple files for security vulnerabilities.

    Args:
        selected_files (List[str]): List of file paths (filenames only) to analyze.
        codebase_path (Path): Path to the codebase directory.
        actor_id (str): Actor ID.
        info_scan_id (str): InfoScan ID.
    """
    # --- Create Info entry here ---
    info_id = str(uuid.uuid4())
    project_name = codebase_path.name
    now_utc = datetime.now(timezone.utc)
    IST = timezone(timedelta(hours=5, minutes=30))
    if os.path.exists("/.dockerenv"):
        now_ist = now_utc.astimezone(IST) + timedelta(minutes=20)
    else:
        now_ist = now_utc.astimezone(IST)
    info = Info(
        id=info_id,
        name=project_name,
        repo_name=project_name,
        scan_date=now_ist,
        is_updated=False,
        is_deleted=False,
        status=InfoStatusEnum.NOT_STARTED
    )
    info.save()
    Config.logger.info(f"Created Info entry with status 'Not_Started': {info.to_json()}")

    # --- Immediately update InfoScan.sast_info_id ---
    info_scan = InfoScan.objects(id=info_scan_id).first()
    if info_scan:
        info_scan.sast_info_id = info
        info_scan.save()
        Config.logger.info(f"Updated InfoScan {info_scan_id} sast_info_id with Info {info_id}")

    if not info_id:
        update_info_status(info_id, InfoStatusEnum.FAILED)
        return

    update_info_status(info_id, InfoStatusEnum.IN_PROGRESS)

    analyzer = CodeAnalyzer()
    reports_array = []
    for file_path in selected_files:
        try:
            full_path = codebase_path / file_path
            with open(full_path, "r", encoding="utf-8") as f:
                content = f.read()
            report = analyzer.analyze_code(content, file_path)
            reports_array.append(
                report.model_dump() if hasattr(report, "model_dump") else report
            )
        except Exception as file_exc:
            Config.logger.error(f"Error reading or analyzing {file_path}: {str(file_exc)}")
            reports_array.append({
                "error": str(file_exc)
            })


    # Save report to Mongo
    try:
        save_vulnerability_report(info_id, actor_id, reports_array)
    except Exception as e:
        Config.logger.error(f"Failed to save vulnerability report: {str(e)}")
        Config.logger.error(traceback.format_exc())
        update_info_status(info_id, InfoStatusEnum.FAILED)
        raise HTTPException(status_code=500, detail=str(e))

    update_info_status(info_id, InfoStatusEnum.COMPLETED)
