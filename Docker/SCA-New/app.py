# filepath: app.py
import os
import uuid
import logging
import subprocess
from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.responses import JSONResponse
from pymongo import MongoClient

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("app")

# FastAPI app
app = FastAPI()

# Env vars
MONGO_HOST = os.getenv("MONGODB_HOST", "localhost")
MONGO_DB = os.getenv("MONGODB_DB", "security_scan")
MONGO_USER = os.getenv("MONGODB_USER", "admin")
MONGO_PASS = os.getenv("MONGODB_PASSWORD", "password123")
NVD_API_KEY = os.getenv("NVD_API_KEY")

UPLOAD_DIR = "uploads"
REPORTS_DIR = "reports"

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# Mongo client
mongo_uri = f"mongodb://{MONGO_USER}:{MONGO_PASS}@{MONGO_HOST}:27017/"
client = MongoClient(mongo_uri)
db = client[MONGO_DB]
reports_collection = db["reports"]


@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    try:
        # Generate ID and file paths
        file_id = str(uuid.uuid4())
        save_path = os.path.join(UPLOAD_DIR, f"{file_id}_{file.filename}")
        report_path = os.path.join(REPORTS_DIR, file_id)
        os.makedirs(report_path, exist_ok=True)

        logger.info(f"File upload initiated - Filename: {file.filename}")
        logger.info(f"Generated file ID: {file_id}, Saving to: {save_path}")

        # Save uploaded file
        with open(save_path, "wb") as f:
            content = await file.read()
            f.write(content)

        logger.info(f"File saved successfully - Size: {len(content)} bytes")

        # Run Dependency-Check inside Docker
        scan_path = f"./uploads/{os.path.basename(save_path)}"
        cmd = [
            "docker", "run", "--rm",
            "-v", f"{os.path.abspath(UPLOAD_DIR)}:/src",
            "-v", f"{os.path.abspath(report_path)}:/report",
            "owasp/dependency-check",
            "--nvdApiKey", NVD_API_KEY,
            "--scan", scan_path,
            "--out", "/report",
            "--format", "JSON",
        ]

        logger.info(f"Starting Dependency-Check scan for {file.filename}")
        result = subprocess.run(cmd, capture_output=True, text=True)

        if result.returncode != 0:
            logger.error(f"Dependency-Check scan failed: {result.stderr}")
            raise HTTPException(status_code=500, detail="Dependency-Check failed")

        # Load JSON report
        report_file = os.path.join(report_path, "dependency-check-report.json")
        if not os.path.exists(report_file):
            raise HTTPException(status_code=500, detail="Report not generated")

        with open(report_file, "r") as f:
            report_json = f.read()

        # Insert into MongoDB
        reports_collection.insert_one({
            "file_id": file_id,
            "filename": file.filename,
            "report": report_json
        })

        logger.info(f"Report saved to MongoDB for file {file.filename}")

        return JSONResponse(content={
            "file_id": file_id,
            "message": "Scan completed successfully",
            "report_file": f"/reports/{file_id}/dependency-check-report.json"
        })

    except Exception as e:
        logger.error(f"Error during scan: {e}")
        raise HTTPException(status_code=500, detail=str(e))
