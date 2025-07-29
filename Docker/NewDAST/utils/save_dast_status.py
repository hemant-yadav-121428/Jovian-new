import sys
import json
from datetime import datetime
import os

# Ensure the app root is in sys.path for imports
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils.mongo import mongoengine_connect
from mongomodel import DASTScanStatus

def save_dast_status(json_path):
    mongoengine_connect()
    with open(json_path, "r") as f:
        data = json.load(f)
    scan_doc = DASTScanStatus(
        status=data.get("status"),
        target=data.get("target"),
        results=data.get("results"),
        created_on=datetime.utcnow()
    )
    scan_doc.save()
    print(f"Saved DAST scan status to MongoDB for target: {data.get('target')}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python save_dast_status.py <status_json_path>")
        sys.exit(1)
    save_dast_status(sys.argv[1])


