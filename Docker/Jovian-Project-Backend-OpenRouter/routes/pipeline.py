from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from uuid import uuid4
from flask import Blueprint, request, jsonify
import requests
from services.file_selection import download_github_repo
from services.yaml_generation import yaml_main
from services.sast import analyze_files
from mongomodels import Actor, Info, InfoScan, InfoStatusEnum
from datetime import datetime, timedelta, timezone

pipeline_bp = Blueprint('pipeline', __name__, url_prefix='/api')

# Define IST timezone using built-in datetime
IST = timezone(timedelta(hours=5, minutes=30))

@pipeline_bp.route('/analysis/all', methods=['POST'])
def api():
    data = request.json
    print("Received data:", data)

    repo_URL = data.get('repo_URL')
    actor_id = data.get('actor_id')
    scan_type = data.get('scan_type', [])
    dast_url = data.get('dast_url')

    # Time and ID setup
    now_utc = datetime.now(timezone.utc)
    # Use IST timezone directly, no pytz
    date = now_utc.astimezone(IST) + timedelta(minutes=20) if os.path.exists("/.dockerenv") else now_utc.astimezone(IST)

    info_scan_id = str(uuid4())
    actor_ref = Actor.objects(id=actor_id).first()

    # Create InfoScan record first
    info_scan = InfoScan(
        id=info_scan_id,
        date=date,
        actor_id=actor_ref,
        sast_info_id=None,
        tm_info_id=None,
        dast_info_id=None,
        sca_info_id=None
    )
    info_scan.save()
    # Special handling: if ONLY "dast" is requested, skip repo download
    if scan_type == ['dast']:
        # Generate scan_id for DAST
        scan_id = str(uuid4())
        # Create Info document with NOT_STARTED status
        info_doc = Info(
            id=scan_id,
            name=dast_url,
            repo_name=dast_url,
            scan_date=datetime.utcnow(),
            is_updated=False,
            is_deleted=False,
            updated_on=None,
            deleted_on=None,
            status=InfoStatusEnum.NOT_STARTED
        )
        info_doc.save()
        # Link to InfoScan
        info_scan.dast_info_id = info_doc
        info_scan.save()

        # Now call the DAST API
        def run_dast():
            try:
                # Set status to IN_PROGRESS
                info_doc.status = InfoStatusEnum.IN_PROGRESS
                info_doc.save()

                print("Running DAST scan with URL:", dast_url)
                resp = requests.post('http://dast:8000/scan', json={"url": dast_url, "scan_id": scan_id})
                if resp.status_code != 200:
                    return ("dast", None)
                print("DAST scan started with ID:", scan_id)
                return ("dast", scan_id)
            except Exception as e:
                print("DAST scan error:", e)
                return ("dast", None)

        scan_name, info_id = run_dast()
        return jsonify({
            "message": "DAST scan executed",
            "info_scan_id": info_scan_id,
            "results": {scan_name: info_id}
        }), 200

    # Otherwise, download repo and run applicable scans
    repo_data = download_github_repo(repo_URL, actor_id=actor_id)

    def run_threat_modeling():
        yaml_main(
            repo_data['selected_files'],
            repo_data['codebase_path'],
            actor_id,
            info_scan_id
        )
        return ('threat_modeling', info_scan_id)

    def run_sast():
        analyze_files(
            repo_data['selected_files'],
            repo_data['codebase_path'],
            actor_id,
            info_scan_id
        )
        return ('sast', info_scan_id)

    def run_dast():
        try:
            print("Running DAST scan with URL:", dast_url)
            resp = requests.post('http://dast:8000/scan', json={"url": dast_url})
            if resp.status_code != 200:
                return ("dast", None)
            scan_id = resp.json().get("scan_id")
            print("DAST scan completed with ID:", scan_id)
            return ("dast", scan_id)
        except Exception as e:
            print("DAST scan error:", e)
            return ("dast", None)

    scan_map = {
        'threat_modeling': run_threat_modeling,
        'sast': run_sast,
        'dast': run_dast,
    }

    futures = {}
    results = {}

    with ThreadPoolExecutor() as executor:
        for scan in scan_type:
            if scan in scan_map:
                futures[executor.submit(scan_map[scan])] = scan

        for future in as_completed(futures):
            scan_name, info_id = future.result()
            results[scan_name] = info_id
            if info_id:
                info_ref = Info.objects(id=info_id).first()
                if scan_name == 'threat_modeling':
                    info_scan.tm_info_id = info_ref
                elif scan_name == 'sast':
                    info_scan.sast_info_id = info_ref
                elif scan_name == 'dast':
                    info_scan.dast_info_id = info_ref

    info_scan.save()
    return jsonify({
        "message": "Pipeline executed",
        "info_scan_id": info_scan_id,
        "results": results
    }), 200
