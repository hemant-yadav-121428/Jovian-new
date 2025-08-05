import os
import re
import json
import uuid
import logging
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Union

import asyncio
from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks, Query, Depends
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.status import (
    HTTP_202_ACCEPTED,
    HTTP_400_BAD_REQUEST,
    HTTP_404_NOT_FOUND,
    HTTP_500_INTERNAL_SERVER_ERROR,
)
from starlette.requests import Request
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from werkzeug.utils import secure_filename

from config.config import settings
from models import ScanRepository

# ---------- Logging ----------
logging.basicConfig(
    level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s"
)
logger = logging.getLogger("scanner_app")

# ---------- FastAPI app ----------
app = FastAPI(title="Dependency-Check Scanner API", version="1.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # tighten for production
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.TRUSTED_HOSTS)
app.add_middleware(SessionMiddleware, secret_key=settings.SECRET_KEY)

# Ensure persistence directories exist
os.makedirs(settings.UPLOAD_FOLDER, exist_ok=True)
os.makedirs(settings.REPORT_FOLDER, exist_ok=True)

# ---------- Database / Repository dependency ----------
_mongo_client: Optional[AsyncIOMotorClient] = None

async def get_db() -> AsyncIOMotorDatabase:
    global _mongo_client
    if _mongo_client is None:
        _mongo_client = AsyncIOMotorClient(settings.MONGO_URI)
    return _mongo_client[settings.DATABASE_NAME]

async def get_scan_repo(db: AsyncIOMotorDatabase = Depends(get_db)) -> ScanRepository:
    return ScanRepository(db)

# ---------- Response Schemas ----------

class Vulnerability(BaseModel):
    package: Optional[str]
    name: Optional[str]
    severity: Optional[str]
    description: Optional[str]
    cwe: Optional[Union[str, List[str]]]
    cvssv3: Optional[dict]
    cvssv2: Optional[dict]
    notes: Optional[str]
    references: Optional[List[dict]]
    vulnerableSoftware: Optional[List[dict]]
    source: Optional[str]

class ScanCreateResponse(BaseModel):
    scan_id: str
    status: str
    message: str

class ScanStatusResponse(BaseModel):
    scan_id: str
    status: str
    created_at: Optional[datetime]
    completed_at: Optional[datetime]
    vulnerability_count: int
    error_message: Optional[str]
    vulnerabilities: List[Vulnerability] = []

# ---------- Helpers ----------

def allowed_file(filename: str) -> bool:
    return "." in filename and Path(filename).suffix.lower() in [ext.lower() for ext in settings.ALLOWED_EXTENSIONS]

def sanitize_filename(filename: str) -> str:
    safe = secure_filename(filename)
    if not re.match(r"^[a-zA-Z0-9_.-]+$", safe):
        raise ValueError("Filename contains invalid characters after sanitization.")
    return safe

def parse_dependency_check_report(report_path: str) -> List[dict]:
    with open(report_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    vulns = []
    for dependency in data.get("dependencies", []):
        for vuln in dependency.get("vulnerabilities", []):
            vulns.append({
                "package": dependency.get("fileName"),
                "name": vuln.get("name"),
                "severity": vuln.get("severity"),
                "description": vuln.get("description"),
                "cwe": vuln.get("cwes") if "cwes" in vuln else vuln.get("cwe"),
                "cvssv3": vuln.get("cvssv3"),
                "cvssv2": vuln.get("cvssv2"),
                "notes": vuln.get("notes", ""),
                "references": vuln.get("references", []),
                "vulnerableSoftware": vuln.get("vulnerableSoftware", []),
                "source": vuln.get("source"),
            })
    return vulns

def run_dependency_check_cli(scan_target: str, output_dir: str) -> None:
    """
    Executes the bundled OWASP Dependency-Check CLI.
    """
    dc_home = os.environ.get("DEP_CHECK_HOME", "/opt/dependency-check")
    script = os.path.join(dc_home, "bin", "dependency-check.sh")
    if not os.path.isfile(script):
        raise RuntimeError(f"Dependency-Check CLI script not found at {script}")

    cmd = [
        script,
        "--scan", scan_target,
        "--format", "JSON",
        "--out", output_dir
    ]
    # Blocking call
    result = subprocess.run(
        cmd,
        check=True,
        capture_output=True,
        text=True,
        timeout=settings.SCAN_TIMEOUT
    )
    if result.returncode != 0:
        stderr = result.stderr or ""
        raise RuntimeError(f"Dependency-Check failed: {stderr.strip()}")

# ---------- Scan execution logic ----------

async def perform_scan_and_update(scan_id: str, stored_filepath: str, report_dir: str, repo: ScanRepository):
    try:
        logger.info(f"[{scan_id}] Starting dependency-check for {stored_filepath}")
        await repo.update_status(scan_id, "scanning")
        # Run CLI off event loop
        await run_in_threadpool(lambda: run_dependency_check_cli(stored_filepath, report_dir))

        report_file = os.path.join(report_dir, "dependency-check-report.json")
        if not os.path.exists(report_file):
            msg = "Expected report not found after scan."
            logger.error(f"[{scan_id}] {msg}")
            await repo.mark_failed(scan_id, msg)
            return

        vulnerabilities = parse_dependency_check_report(report_file)
        await repo.mark_completed(scan_id, vulnerabilities, report_file)
        logger.info(f"[{scan_id}] Scan completed: {len(vulnerabilities)} vulnerabilities.")

    except subprocess.CalledProcessError as e:
        stderr = e.stderr or ""
        logger.error(f"[{scan_id}] Dependency-Check subprocess error: {stderr.strip()}")
        await repo.mark_failed(scan_id, f"Dependency-Check error: {stderr.strip()}")
    except Exception as e:
        logger.exception(f"[{scan_id}] Scan failed with exception.")
        await repo.mark_failed(scan_id, str(e))

# ---------- Routes ----------

@app.post("/scan", response_model=ScanCreateResponse, status_code=HTTP_202_ACCEPTED)
async def upload_and_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    repo: ScanRepository = Depends(get_scan_repo)
):
    if not file:
        logger.warning("Upload request missing file.")
        raise HTTPException(status_code=HTTP_400_BAD_REQUEST, detail="No file provided.")

    original_filename = file.filename or ""
    if original_filename.strip() == "":
        raise HTTPException(status_code=HTTP_400_BAD_REQUEST, detail="Filename empty.")

    if not allowed_file(original_filename):
        logger.warning("Disallowed file type upload attempt: %s", original_filename)
        raise HTTPException(status_code=HTTP_400_BAD_REQUEST, detail="File type not allowed.")

    contents = await file.read()
    if len(contents) > settings.MAX_FILE_SIZE:
        logger.warning("File too large: %d bytes", len(contents))
        raise HTTPException(status_code=HTTP_400_BAD_REQUEST, detail="File exceeds size limit.")

    try:
        sanitized = sanitize_filename(original_filename)
    except ValueError:
        sanitized = f"file_{uuid.uuid4()}{Path(original_filename).suffix}"

    scan_id = str(uuid.uuid4())
    stored_filename = f"{scan_id}_{sanitized}"
    upload_path = os.path.join(settings.UPLOAD_FOLDER, stored_filename)

    try:
        with open(upload_path, "wb") as f:
            f.write(contents)
    except Exception:
        logger.exception("Failed to write uploaded file to disk.")
        raise HTTPException(status_code=HTTP_500_INTERNAL_SERVER_ERROR, detail="Failed to persist file.")

    report_dir = os.path.join(settings.REPORT_FOLDER, scan_id)
    os.makedirs(report_dir, exist_ok=True)

    now = datetime.utcnow()
    initial_doc = {
        "_id": scan_id,
        "original_filename": original_filename,
        "stored_filename": stored_filename,
        "status": "pending",
        "created_at": now,
        "completed_at": None,
        "vulnerability_count": 0,
        "error_message": None,
        "vulnerabilities": [],
        "raw_report_path": None
    }

    await repo.create(initial_doc)
    logger.info(f"[{scan_id}] Created scan record for {original_filename}")

    background_tasks.add_task(perform_scan_and_update, scan_id, upload_path, report_dir, repo)

    return ScanCreateResponse(
        scan_id=scan_id,
        status="queued",
        message="Scan has been queued and will run asynchronously."
    )

@app.get("/scan/{scan_id}", response_model=ScanStatusResponse)
async def get_scan_status(
    scan_id: str,
    severity: Optional[str] = Query(None, description="Filter vulnerabilities by severity (e.g., HIGH, CRITICAL)"),
    repo: ScanRepository = Depends(get_scan_repo)
):
    doc = await repo.get(scan_id)
    if not doc:
        logger.warning("Scan not found: %s", scan_id)
        raise HTTPException(status_code=HTTP_404_NOT_FOUND, detail="Scan not found.")

    vulns = doc.vulnerabilities or []
    if severity:
        severity_upper = severity.upper()
        vulns = [v for v in vulns if (v.get("severity") or "").upper() == severity_upper]

    response = ScanStatusResponse(
        scan_id=scan_id,
        status=doc.status,
        created_at=doc.created_at,
        completed_at=doc.completed_at,
        vulnerability_count=len(vulns),
        error_message=doc.error_message,
        vulnerabilities=[Vulnerability(**v) for v in vulns]
    )
    return response

@app.get("/healthz")
async def healthz(db: AsyncIOMotorDatabase = Depends(get_db)):
    try:
        await db.command("ping")
        return {"status": "ok", "dependencies": {"mongodb": "reachable"}}
    except Exception as e:
        logger.error("Health check failed: %s", str(e))
        return JSONResponse(status_code=500, content={"status": "error", "details": "MongoDB unreachable"})

# ---------- Exception Handlers ----------

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    logger.warning("HTTP exception at %s: %s", request.url, exc.detail)
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})

@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled exception: %s", str(exc))
    return JSONResponse(status_code=HTTP_500_INTERNAL_SERVER_ERROR, content={"error": "Internal server error."})
