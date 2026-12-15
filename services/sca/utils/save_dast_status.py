import sys
import json
from datetime import datetime, timedelta, timezone
import os
import uuid

# IST timezone (UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))

# Ensure the app root is in sys.path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.mongo import mongoengine_connect
from mongomodel import DASTScanStatus, Info, InfoStatusEnum

def save_dast_status(json_path, info_id):
    mongoengine_connect()
    with open(json_path, "r") as f:
        data = json.load(f)
    scan_doc = DASTScanStatus(
        id=str(uuid.uuid4()),
        info_id=Info.objects(id=str(info_id)).first(),
        status=data.get("status"),
        target=data.get("target"),
        results=data.get("results"),
        created_on=datetime.now(IST)
    )
    scan_doc.save()
    # Update Info status to COMPLETED
    if info_id:
        info_doc = Info.objects(id=info_id).first()
        if info_doc:
            info_doc.status = InfoStatusEnum.COMPLETED
            info_doc.save()
    print(f"Saved DAST scan status to MongoDB for target: {data.get('target')}")
    

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python save_dast_status.py <status_json_path> <info_id>")
        sys.exit(1)
    save_dast_status(sys.argv[1], sys.argv[2])


