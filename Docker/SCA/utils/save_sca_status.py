import sys
import json
import os
import uuid
from datetime import datetime
from utils.mongo import mongoengine_connect
from mongomodels import SCAStatus, Info, InfoStatusEnum

def save_sca_status(json_path, info_id):
    mongoengine_connect()
    with open(json_path, "r") as f:
        data = json.load(f)
    scan_doc = SCAStatus(
        id=str(uuid.uuid4()),
        info_id=Info.objects(id=str(info_id)).first(),
        status=data.get("status", "COMPLETED"),
        target=data.get("target"),
        results=data,
        created_on=datetime.utcnow()
    )
    scan_doc.save()
    if info_id:
        info_doc = Info.objects(id=info_id).first()
        if info_doc:
            info_doc.status = InfoStatusEnum.COMPLETED
            info_doc.save()
    print(f"Saved SCA scan status to MongoDB for target: {data.get('target')}")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python save_sca_status.py <status_json_path> <info_id>")
        sys.exit(1)
    save_sca_status(sys.argv[1], sys.argv[2])
    