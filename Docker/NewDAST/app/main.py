from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel
import subprocess
import os
import json
import uuid
import time
import threading
import asyncio

app = FastAPI()

OUTPUT_DIR = os.environ.get("OUTPUT_DIR", "/app/output")
SCAN_STATUS_DIR = os.path.join(OUTPUT_DIR, "scan_status")
os.makedirs(SCAN_STATUS_DIR, exist_ok=True)
DAST_SCRIPT = "./dast.sh"

SCAN_TIMEOUT_SECONDS = 1800  # 30 minutes, adjust as needed


class ScanRequest(BaseModel):
    url: str


def stream_logs(process):
    for line in iter(process.stdout.readline, b''):
        print(line.decode(), end='')


@app.post("/scan")
def start_scan(request: ScanRequest):
    target_url = request.url.strip()
    scan_id = str(uuid.uuid4())
    status_file = os.path.join(SCAN_STATUS_DIR, f"{scan_id}.json")
    
    print(f"Starting DAST scan for URL: {target_url} with scan ID: {scan_id}")
    
    # Write initial status with start_time
    with open(status_file, "w") as f:
        json.dump({"status": "running", "target": target_url, "start_time": time.time()}, f)

    # Start scan in background and stream logs
    process = subprocess.Popen(
        ["bash", DAST_SCRIPT, target_url, scan_id],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT
    )
    threading.Thread(target=stream_logs, args=(process,), daemon=True).start()

    return {"scan_id": scan_id, "status": "started"}


@app.get("/scan/{scan_id}/status")
def get_scan_status(scan_id: str):
    status_file = os.path.join(SCAN_STATUS_DIR, f"{scan_id}.json")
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


@app.websocket("/ws/scan-status/{scan_id}")
async def websocket_scan_status(websocket: WebSocket, scan_id: str):
    await websocket.accept()
    status_file = os.path.join(SCAN_STATUS_DIR, f"{scan_id}.json")
    try:
        while True:
            if os.path.exists(status_file):
                with open(status_file, "r") as f:
                    status = json.load(f)
                await websocket.send_json(status)
                if status.get("status") != "running":
                    break
            await asyncio.sleep(2)
    except WebSocketDisconnect:
        print(f"WebSocket disconnected for scan {scan_id}")
    except Exception as e:
        print(f"Error: {e}")
    finally:
        await websocket.close()
