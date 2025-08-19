import os
import json
import subprocess
from uuid import uuid4
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from utils.app_config import AppConfig
from utils.mongo import mongoengine_connect
from mongomodels import Info, InfoStatusEnum
from save_sca_status import save_sca_status

# FastAPI app initialization
app = FastAPI(title="SCA Scanner API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"],
)

# Connect to MongoDB
mongoengine_connect()

@app.post("/upload")
async def upload_and_scan(file: UploadFile = File(...)):
    # Step 1 – Save uploaded file
    file_id = str(uuid4())
    filename = f"{file_id}_{file.filename}"
    filepath = os.path.join(AppConfig.UPLOAD_FOLDER, filename)
    with open(filepath, "wb") as f:
        f.write(await file.read())

    # Step 2 – Create report directory
    report_path = os.path.join(AppConfig.REPORT_FOLDER, file_id)
    os.makedirs(report_path, exist_ok=True)

    # Step 3 – Save Info doc in Mongo (status RUNNING)
    info_doc = Info(id=file_id, target=filename, status=InfoStatusEnum.RUNNING)
    info_doc.save()

    # Step 4 – Run OWASP Dependency-Check automatically
    cmd = [
        AppConfig.DEP_CHECK_PATH,
        "--nvdApiKey", AppConfig.NVD_API_KEY,
        "--scan", filepath,
        "--out", report_path,
        "--format", "JSON"
    ]
    AppConfig.logger.info(f"Running Dependency-Check for {filename}")
    try:
        subprocess.run(cmd, check=True)
    except subprocess.CalledProcessError as e:
        info_doc.status = InfoStatusEnum.FAILED
        info_doc.save()
        raise HTTPException(status_code=500, detail=f"Dependency-Check failed: {e}")

    # Step 5 – Save results in Mongo
    json_report_path = os.path.join(report_path, "dependency-check-report.json")
    if os.path.exists(json_report_path):
        save_sca_status(json_report_path, file_id)
    else:
        info_doc.status = InfoStatusEnum.FAILED
        info_doc.save()
        raise HTTPException(status_code=500, detail="Report not generated")

    # Step 6 – Parse vulnerabilities for API response
    with open(json_report_path) as f:
        data = json.load(f)

    vulnerabilities = []
    for dependency in data.get('dependencies', []):
        for vuln in dependency.get('vulnerabilities', []):
            vulnerabilities.append({
                'package': dependency.get('fileName'),
                'name': vuln.get('name'),
                'severity': vuln.get('severity'),
                'description': vuln.get('description'),
                'cwe': vuln.get('cwe'),
                'cvssScore': vuln.get('cvssScore')
            })

    return {"file_id": file_id, "vulnerabilities": vulnerabilities}
