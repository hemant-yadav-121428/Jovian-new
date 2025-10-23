from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import json
from uuid import uuid4
from flask import Blueprint, request, jsonify
import requests
# MODIFIED: Changed the import to the new generic download function
from services.file_selection import download_git_repo
from services.yaml_generation import yaml_main
from services.sast import analyze_files
from mongomodels import Actor, Info, InfoScan, InfoStatusEnum
from datetime import datetime, timedelta, timezone
from werkzeug.datastructures import FileStorage

# IST timezone (UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))

pipeline_bp = Blueprint('pipeline', __name__, url_prefix='/api')

@pipeline_bp.route('/analysis/all', methods=['POST'])
def api():
    # Accept both JSON and multipart/form-data
    content_type = request.headers.get('Content-Type', '')
    is_multipart = content_type.startswith('multipart/form-data')

    if is_multipart:
        form = request.form.to_dict()
        files = request.files
        # Parse fields
        repo_URL = form.get('repo_URL')
        actor_id = form.get('actor_id')
        dast_url = form.get('dast_url')
        # Access token is now used for private GitHub/GitLab repos
        access_token = form.get('access_token')
        try:
            scan_type = json.loads(form.get('scan_type', '[]'))
        except Exception:
            scan_type = []
        # Files
        repo_zip_file: FileStorage | None = files.get('file')
        sca_file: FileStorage | None = files.get('sca_file')
    else:
        data = request.json or {}
        repo_URL = data.get('repo_URL')
        actor_id = data.get('actor_id')
        scan_type = data.get('scan_type', [])
        dast_url = data.get('dast_url')
        access_token = data.get('access_token') # Also get token from JSON body
        repo_zip_file = None
        sca_file = None

    print("Received scan_type:", scan_type)

    info_scan_id = str(uuid4())
    actor_ref = Actor.objects(id=actor_id).first()

    try:
        repo_data = {}
        if ('sast' in scan_type or 'threat_modeling' in scan_type):
            if not repo_URL:
                 raise ValueError("repo_URL is required for SAST or Threat Modeling scans.")
            
            # MODIFIED: Calling the new function to handle GitHub/GitLab and private repos
            repo_data = download_git_repo(
                repo_URL, 
                access_token=access_token, 
                actor_id=actor_id
            )

        # Create InfoScan entry
        info_scan = InfoScan(
            id=info_scan_id,
            date=datetime.now(IST),
            actor_id=actor_ref,
            sast_info_id=None,
            tm_info_id=None,
            dast_info_id=None,
            sca_info_id=None
        )
        info_scan.save()

        # --- Scan runners ---
        def run_sast():
            analyze_files(repo_data['selected_files'], repo_data['codebase_path'], actor_id, info_scan_id, repo_URL, repo_data['repo_name'])
            return ('sast', info_scan_id)

        def run_threat_modeling():
            yaml_main(repo_data['selected_files'], repo_data['codebase_path'], actor_id, info_scan_id, repo_URL, repo_data['repo_name'])
            return ('threat_modeling', info_scan_id)

        def run_dast():
            try:
                print("Running DAST scan with URL:", dast_url)
                resp = requests.post(
                    'http://dast:8000/scan',
                    json={"url": dast_url, "info_scan_id": info_scan_id},
                    timeout=120
                )
                if resp.status_code != 200:
                    print("DAST scan failed:", resp.text)
                    return ("dast", None)
                return ("dast", info_scan_id)
            except Exception as e:
                print("DAST scan error:", e)
                return ("dast", None)

        def run_sca():
            try:
                if not sca_file:
                    print("SCA file not provided in multipart form-data.")
                    return ("sca", None)

                print(f"Running SCA scan... Forwarding file: {sca_file.filename}")

                files_payload = {
                    "file": (
                        sca_file.filename or "dependency-file",
                        sca_file.stream,
                        sca_file.mimetype or "application/octet-stream"
                    )
                }
                data_payload = {
                    "info_scan_id": info_scan_id,
                    "actor_id": actor_id
                }

                resp = requests.post(
                    "http://sca:9000/upload",
                    files=files_payload,
                    data=data_payload,
                    timeout=600
                )

                if resp.status_code != 200:
                    print(f"SCA service returned an error {resp.status_code}: {resp.text}")
                    return ("sca", None)

                # FIXED: The original code returned 'info_id', which was not defined here.
                # Changed to 'info_scan_id' for consistency with other runner functions.
                return ("sca", info_scan_id)
            except Exception as e:
                print("SCA scan error:", e)
                return ("sca", None)

        # Dynamic scan map
        scan_map = {
            'sast': run_sast,
            'threat_modeling': run_threat_modeling,
            'dast': run_dast,
            'sca': run_sca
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
                    elif scan_name == 'sca':
                        info_scan.sca_info_id = info_ref

        info_scan.save()

        return jsonify({
            "message": "Pipeline executed",
            "info_scan_id": info_scan_id,
            "results": results
        }), 200

    except Exception as e:
        print(f"[ERROR] Pipeline execution failed: {e}")
        return jsonify({
            "message": "Pipeline execution failed",
            "info_scan_id": info_scan_id,
            "error": str(e)
        }), 500

    finally:
        # Cleanup after everything
        try:
            import shutil
            base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
            folders_to_clean = ["extracted_repo", "output", "reports"]
            for folder in folders_to_clean:
                path = os.path.join(base_dir, folder)
                if os.path.exists(path):
                    shutil.rmtree(path)
                    print(f"[CLEANUP] Deleted: {path}")
                else:
                    print(f"[CLEANUP] Not found: {path}")
        except Exception as cleanup_err:
            print(f"[CLEANUP ERROR] {cleanup_err}")