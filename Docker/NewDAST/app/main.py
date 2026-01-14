from datetime import datetime, timedelta, timezone
import traceback
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import subprocess
import os
from mongoengine import connect
import json
import uuid
import time
import threading
from utils.config import Config
from bson import json_util
import mongomodel
from utils.mongo import get_mongo_collection, mongoengine_connect

# IST timezone (UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))


app = FastAPI()
# mongoengine_connect()
MONGO_HOST = os.getenv("MONGODB_HOST", "localhost")
MONGO_PORT = int(os.getenv("MONGODB_PORT", "27017"))
MONGO_DB = os.getenv("MONGODB_DB", "Jovian")


# ------------------ MongoEngine Connect ------------------
connect(
    db=MONGO_DB,
    host=MONGO_HOST,
    port=MONGO_PORT,
    alias="default"
)


# Add the CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

OUTPUT_DIR = os.environ.get("OUTPUT_DIR", "/app/output")
SCAN_STATUS_DIR = os.path.join(OUTPUT_DIR, "scan_status")
os.makedirs(SCAN_STATUS_DIR, exist_ok=True)
DAST_SCRIPT = "./dast.sh"

SCAN_TIMEOUT_SECONDS = 1800  # 30 minutes

class ScanRequest(BaseModel):
    url: str
    info_scan_id: str = None 

def stream_logs(process, info_id):
    """Pipe child process logs to both file and configured logger in near real-time."""
    log_file_path = os.path.join(OUTPUT_DIR, f"{info_id}.log")
    with open(log_file_path, "a", encoding="utf-8", buffering=1) as log_file:
        for line in iter(process.stdout.readline, ''):
            log_file.write(line)
            log_file.flush()
            Config.logger.info(f"[DAST {info_id}] {line.rstrip()}")
    return_code = process.wait()
    if return_code == 0:
        Config.logger.info(f"DAST scan {info_id} completed successfully")
    else:
        Config.logger.error(f"DAST scan {info_id} exited with code {return_code}")


def update_info_status(info_id: str, status: mongomodel.InfoStatusEnum):
    """Update Info.status in MongoDB."""
    try:
        info = mongomodel.Info.objects(id=str(info_id)).first()
        if info:
            info.status = status
            info.save()
            Config.logger.info(f"Updated Info {info_id} status to '{status}'")
    except Exception as e:
        Config.logger.error(f"Failed to update Info status to '{status}': {str(e)}")

@app.post("/scan")
def start_scan(request: ScanRequest):
    dast_url = request.url.strip()
    info_scan_id = request.info_scan_id
    info_id = str(uuid.uuid4())
    status_file = os.path.join(SCAN_STATUS_DIR, f"{info_id}.json")

        # --- Create Info entry here ---\
    info = mongomodel.Info(
        id=info_id,
        name=dast_url,
        repo_name=dast_url,
        scan_date=datetime.now(IST),
        is_updated=False,
        is_deleted=False,
        status=mongomodel.InfoStatusEnum.NOT_STARTED
    )
    info.save()
    Config.logger.info(f"Created Info entry with status 'Not_Started': {info.to_json()}")

    # --- Immediately update InfoScan.dast_info_id ---
    info_scan = mongomodel.InfoScan.objects(id=info_scan_id).first()
    if info_scan:
        info_scan.dast_info_id = info
        info_scan.save()
        Config.logger.info(f"Updated InfoScan {info_scan_id} dast_info_id with Info {info_id}")

    if not info_id:
        update_info_status(info_id, mongomodel.InfoStatusEnum.FAILED)
        return

    update_info_status(info_id, mongomodel.InfoStatusEnum.IN_PROGRESS)

    Config.logger.info(f"Starting DAST scan for URL: {dast_url} with info ID: {info_id}")

    with open(status_file, "w") as f:
        json.dump({"status": "running", "target": dast_url, "start_time": time.time()}, f)

    process = subprocess.Popen(
        ["bash", DAST_SCRIPT, dast_url, info_id],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        encoding="utf-8",
        errors="replace"
    )
    threading.Thread(target=stream_logs, args=(process, info_id), daemon=True).start()

    return {"info_id": info_id, "status": "started"}

@app.get("/scan/{info_id}/status")
def get_scan_status(info_id: str):
    status_file = os.path.join(SCAN_STATUS_DIR, f"{info_id}.json")
    if not os.path.exists(status_file):
        raise HTTPException(status_code=404, detail="Scan ID not found")

    with open(status_file, "r") as f:
        status = json.load(f)

    if status.get("status") == "running":
        start_time = status.get("start_time")
        if start_time and (time.time() - start_time > SCAN_TIMEOUT_SECONDS):
            status["status"] = "timeout"
            with open(status_file, "w") as f:
                json.dump(status, f)
            raise HTTPException(status_code=408, detail="Scan timed out")

    return status

@app.get("/scan/{info_id}")
def get_scan_report(info_id: str):
    try:
        collection = get_mongo_collection("dast_report")
        data = collection.find_one({"info_id": info_id})
        Config.logger.info("Data fetched successfully")
        if not data:
            return JSONResponse(content={"error": "No report found for this info_id"}, status_code=404)
        return JSONResponse(content=json.loads(json_util.dumps(data)), status_code=200)
    except Exception as e:
        Config.logger.error(f"Error fetching the file in Mongo: {str(e)}")
        Config.logger.error(f"Stack trace: {traceback.format_exc()}")
        return JSONResponse(content={"error": "Internal server error"}, status_code=500)
