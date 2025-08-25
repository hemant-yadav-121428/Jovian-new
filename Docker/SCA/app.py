import os
import uuid
import logging
import subprocess
from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.responses import JSONResponse
from pymongo import MongoClient
import json

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("app")

app = FastAPI()

# Env vars
MONGO_HOST = os.getenv("MONGODB_HOST", "localhost")
MONGO_PORT = os.getenv("MONGODB_PORT", "27017")
MONGO_DB = os.getenv("MONGODB_DB", "security_scan")
NVD_API_KEY = os.getenv("NVD_API_KEY")

UPLOAD_DIR = "/uploads"
REPORTS_DIR = "/reports"

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)

# MongoDB connection
mongo_uri = f"mongodb://{MONGO_HOST}:{MONGO_PORT}/{MONGO_DB}"

client = MongoClient(mongo_uri)
db = client[MONGO_DB]
reports_collection = db["sca_reports"]   # renamed collection for clarity

@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    try:
        file_id = str(uuid.uuid4())
        save_path = os.path.join(UPLOAD_DIR, f"{file_id}_{file.filename}")
        report_dir = os.path.join(REPORTS_DIR, file_id)
        os.makedirs(report_dir, exist_ok=True)

        # Save uploaded file
        with open(save_path, "wb") as f:
            content = await file.read()
            f.write(content)

        logger.info(f"File saved: {save_path}")

        # Run Dependency-Check directly
        cmd = [
            "dependency-check",
            "--nvdApiKey", NVD_API_KEY,
            "--scan", save_path,
            "--out", report_dir,
            "--format", "JSON",
        ]
        logger.info(f"Running Dependency-Check: {' '.join(cmd)}")
        subprocess.run(cmd, check=True)

        report_file = os.path.join(report_dir, "dependency-check-report.json")
        if not os.path.exists(report_file):
            raise HTTPException(status_code=500, detail="Report not generated")

        with open(report_file, "r") as f:
            report_json = json.load(f)

        # Save to Mongo
        reports_collection.insert_one({
            "file_id": file_id,
            "filename": file.filename,
            "report": report_json
        })

        return JSONResponse(content={
            "file_id": file_id,
            "message": "Scan completed successfully",
            "report_file": report_file
        })

    except subprocess.CalledProcessError as e:
        logger.error(f"Dependency-Check failed: {e}")
        raise HTTPException(status_code=500, detail="Dependency-Check failed")
    except Exception as e:
        logger.error(f"Error during scan: {e}")
        raise HTTPException(status_code=500, detail=str(e))
