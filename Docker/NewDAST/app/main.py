import traceback
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware  # Import CORSMiddleware
from flask import jsonify
from pydantic import BaseModel
import subprocess
import os
import json
import uuid
import time
import threading
import asyncio
from utils.config import Config
from bson import json_util
import mongomodel
from utils.mongo import get_mongo_collection

app = FastAPI()

# Add the CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allows all origins
    allow_credentials=True,
    allow_methods=["*"],  # Allows all methods
    allow_headers=["*"],  # Allows all headers
)

OUTPUT_DIR = os.environ.get("OUTPUT_DIR", "/app/output")
SCAN_STATUS_DIR = os.path.join(OUTPUT_DIR, "scan_status")
os.makedirs(SCAN_STATUS_DIR, exist_ok=True)
DAST_SCRIPT = "./dast.sh"

SCAN_TIMEOUT_SECONDS = 1800  # 30 minutes

class ScanRequest(BaseModel):
    url: str
    info_id: str = None 

def stream_logs(process, info_id):
    log_file_path = os.path.join(OUTPUT_DIR, f"{info_id}.log")
    with open(log_file_path, "a") as log_file:
        for line in iter(process.stdout.readline, b''):
            decoded_line = line.decode()
            print(decoded_line, end='')
            log_file.write(decoded_line)

@app.post("/scan")
def start_scan(request: ScanRequest):
    target_url = request.url.strip()
    info_id = request.info_id 
    status_file = os.path.join(SCAN_STATUS_DIR, f"{info_id}.json")

    print(f"Starting DAST scan for URL: {target_url} with info ID: {info_id}")

    with open(status_file, "w") as f:
        json.dump({"status": "running", "target": target_url, "start_time": time.time()}, f)

    process = subprocess.Popen(
        ["bash", DAST_SCRIPT, target_url, info_id],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT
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
        try:
            collection  = get_mongo_collection("dast_scan_status")
            data = collection.find_one({"info_id":info_id})
            Config.logger.info(f"Data fetched successfuly")
            if not data:
                return jsonify({"error": "No report found for this info_id"}), 404
            return jsonify(json.loads(json_util.dumps(data))), 200
        except Exception as e:
            Config.logger.error(f"Error fetching the file in Mongo: {str(e)}")
            Config.logger.error(f"Stack trace: {traceback.format_exc()}")
            raise
        
    except Exception as e:
        Config.logger.error("Error in get_sast_by_info: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500
    


    
