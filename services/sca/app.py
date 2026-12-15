import io
import json
import logging
import os
import subprocess
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

# IST timezone (UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))

from fastapi import FastAPI, File, Form, UploadFile, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse

from mongoengine import connect
from mongomodel import Info, InfoScan, InfoStatusEnum, SCAResult, SCAUploadedFile

from fastapi.middleware.cors import CORSMiddleware

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("app")

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # or restrict ["http://localhost:4200"] for Angular
    allow_credentials=True,
    allow_methods=["*"],  # important → allows OPTIONS
    allow_headers=["*"],
)

# ------------------ Env Vars ------------------
MONGO_HOST = os.getenv("MONGODB_HOST", "localhost")
MONGO_PORT = int(os.getenv("MONGODB_PORT", "27017"))
MONGO_DB = os.getenv("MONGODB_DB", "Jovian")
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
SCA_PUBLIC_URL = os.getenv("SCA_PUBLIC_URL", "http://localhost:9000").rstrip('/')

UPLOAD_DIR = "/uploads"
REPORTS_DIR = "/reports"

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# ------------------ MongoEngine Connect ------------------
connect(
    db=MONGO_DB,
    host=MONGO_HOST,
    port=MONGO_PORT,
    alias="default"
)

# ------------------ Helpers ------------------
def update_info_status(info_id: str, status: InfoStatusEnum):
    try:
        info = Info.objects(id=info_id).first()
        if info:
            info.status = status
            info.save()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


def build_file_url(file_id: str) -> str:
    return f"{SCA_PUBLIC_URL}/files/{file_id}"


def store_uploaded_file(file_id: str, filename: str, content_type: Optional[str], content: bytes) -> None:
    try:
        SCAUploadedFile.objects(id=file_id).delete()
        upload = SCAUploadedFile(
            id=file_id,
            file_name=filename,
            content_type=content_type or "application/octet-stream"
        )
        upload.file.put(content, filename=filename, content_type=upload.content_type)
        upload.save()
        logger.info(f"Stored uploaded file {filename} in MongoDB with id {file_id}")
    except Exception as exc:
        logger.error(f"Failed to persist uploaded file {filename}: {exc}")
        raise HTTPException(status_code=500, detail="Could not store uploaded file")

# ------------------ Routes ------------------
@app.post("/upload")
async def upload_file(
    file: UploadFile = File(...),
    info_scan_id: str = Form(...),
    actor_id: str = Form(...),
):
    info_id = None
    try:
        file_id = str(uuid.uuid4())
        save_path = os.path.join(UPLOAD_DIR, f"{file_id}_{file.filename}")
        report_dir = os.path.join(REPORTS_DIR, file_id)
        os.makedirs(report_dir, exist_ok=True)

        # Persist uploaded bytes for both scanning and download
        file_bytes = await file.read()
        store_uploaded_file(file_id, file.filename, file.content_type, file_bytes)

        # --- Create Info entry ---
        info_id = str(uuid.uuid4())
        artifact_url = build_file_url(file_id)
        info = Info(
            id=info_id,
            name=file.filename,
            repo_name=file.filename,
            artifact_id=file_id,
            artifact_url=artifact_url,
            scan_date=datetime.now(IST),
            is_updated=False,
            is_deleted=False,
            status=InfoStatusEnum.NOT_STARTED
        )
        info.save()

        # --- Link Info to InfoScan ---
        info_scan = InfoScan.objects(id=info_scan_id).first()
        if info_scan:
            info_scan.sca_info_id = info
            info_scan.save()

        update_info_status(info_id, InfoStatusEnum.IN_PROGRESS)

        # Save uploaded file to disk for Dependency-Check
        with open(save_path, "wb") as f:
            f.write(file_bytes)

        logger.info(f"File saved: {save_path}")

        # Run Dependency-Check
        cmd = [
            "dependency-check",
            "--nvdApiKey", NVD_API_KEY,
            "--scan", save_path,
            "--out", report_dir,
            "--format", "JSON",
            "--noupdate",
            "--disableOssIndex",      # Disable Sonatype OSS Index
            "--disableRetireJS",      # Disable RetireJS
            "--failOnCVSS", "11"      # Don't fail on vulnerabilities (11 is above max CVSS score)
        ]
        logged_cmd = ["***" if (i > 0 and cmd[i - 1] == "--nvdApiKey") else part for i, part in enumerate(cmd)]
        logger.info(f"Running Dependency-Check: {' '.join(logged_cmd)}")
        result = subprocess.run(
            cmd,
            check=False,  # Don't raise exception immediately
            capture_output=True,
            text=True
        )

        # Log output
        if result.stdout:
            logger.info(f"STDOUT: {result.stdout}")
        if result.stderr:
            logger.warning(f"STDERR: {result.stderr}")

        # Accept exit codes 0 (success) and 1 (vulnerabilities found)
        if result.returncode not in [0, 1]:
            raise Exception(f"Dependency-Check failed with exit code {result.returncode}")

        report_file = os.path.join(report_dir, "dependency-check-report.json")
        if not os.path.exists(report_file):
            raise HTTPException(status_code=500, detail="Report not generated")

        with open(report_file, "r") as f:
            report_json = json.load(f)

        # --- Save scan result into SCAResult collection ---
        sca_result = SCAResult(
            id=str(uuid.uuid4()),
            info_id=info,
            actor_id=actor_id,
            file_id=file_id,
            results=report_json,
            created_on=datetime.now(IST)
        )
        sca_result.save()

        # Mark Info as completed
        info.update(set__status=InfoStatusEnum.COMPLETED)

        return JSONResponse(content={
            "file_id": file_id,
            "message": "Scan completed successfully",
            "report_id": sca_result.id
        })

    except subprocess.CalledProcessError as e:
        logger.error(f"Dependency-Check failed: {e}")
        if info_id:
            update_info_status(info_id, InfoStatusEnum.FAILED)
        raise HTTPException(status_code=500, detail="Dependency-Check failed")

    except Exception as e:
        logger.error(f"Error during scan: {e}")
        if info_id:
            update_info_status(info_id, InfoStatusEnum.FAILED)
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/report/{info_id}")
async def get_report(info_id: str):
    try:
        info = Info.objects(id=info_id).first()
        if not info:
            raise HTTPException(status_code=404, detail="Info not found")

        sca_result = SCAResult.objects(info_id=info).first()
        if not sca_result:
            raise HTTPException(status_code=404, detail="SCA Report not found")

        return JSONResponse(content={
            "info_id": info.id,
            "filename": info.name,
            "status": info.status.value if info.status else None,
            "report": sca_result.results
        })
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error fetching report: {e}")
        raise HTTPException(status_code=500, detail="Failed to fetch report")


@app.get("/files/{file_id}")
async def download_uploaded_file(file_id: str):
    try:
        file_record = SCAUploadedFile.objects(id=file_id).first()
        if not file_record or not file_record.file:
            raise HTTPException(status_code=404, detail="File not found")

        grid_file = file_record.file
        grid_file.seek(0)

        def file_iterator():
            chunk_size = 1024 * 1024
            while True:
                chunk = grid_file.read(chunk_size)
                if not chunk:
                    break
                yield chunk

        headers = {
            "Content-Disposition": f'attachment; filename="{file_record.file_name}"'
        }
        media_type = file_record.content_type or "application/octet-stream"
        return StreamingResponse(file_iterator(), media_type=media_type, headers=headers)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error downloading file {file_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to download file")
