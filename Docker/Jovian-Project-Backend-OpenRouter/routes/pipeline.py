import os
from flask import Blueprint, request, jsonify, current_app
from services.file_selection import download_github_repo
from services.yaml_generation import yaml_main
from services.sast import analyze_files
from mongomodels import InfoScan, Actor, Info
from datetime import datetime, timezone, timedelta
import pytz
from concurrent.futures import ThreadPoolExecutor, as_completed
from uuid import uuid4
import requests

pipeline_bp = Blueprint('pipeline', __name__, url_prefix='/api')

@pipeline_bp.route('/analysis/all', methods=['POST'])
def api():
    data = request.json
    print("Received data:", data)

    repo_URL = data.get('repo_URL')
    actor_id = data.get('actor_id')
    scan_type = data.get('scan_type', [])
    dast_url = data.get('dast_url')

    # # If only DAST is selected, forward to DAST FastAPI backend and return its response
    # if (
    #     isinstance(scan_type, list)
    #     and 'dast' in scan_type
    #     and len(scan_type) == 1
    #     and dast_url
    # ):
    #     try:
    #         resp = requests.post('http://localhost:8000/scan', json={"url": dast_url}, timeout=10)
    #         return (resp.text, resp.status_code, resp.headers.items())
    #     except Exception as e:
    #         return jsonify({"error": str(e)}), 500


    # Step 1: Create blank InfoScan entry
    now_utc = datetime.now(timezone.utc)
    IST = pytz.timezone('Asia/Kolkata')
    if os.path.exists("/.dockerenv"):
        date = now_utc.astimezone(IST) + timedelta(minutes=20)
    else:
        date = now_utc.astimezone(IST)

    info_scan_id = str(uuid4())
    actor_ref = Actor.objects(id=actor_id).first()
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

    repo_data = download_github_repo(repo_URL, actor_id=actor_id)

    def run_threat_modeling():
        yaml_main(
            repo_data['selected_files'],
            repo_data['codebase_path'],
            actor_id,
            info_scan_id  # Pass InfoScan ID
        )
        # Info creation and InfoScan update handled in yaml_generation
        return ('threat_modeling', info_scan_id)

    def run_sast():
        analyze_files(
            repo_data['selected_files'],
            repo_data['codebase_path'],
            actor_id,
            info_scan_id  # Pass InfoScan ID
        )
        # Info creation and InfoScan update handled in sast
        return ('sast', info_scan_id)
    
    def run_dast():
        # Start DAST scan via FastAPI backend
        try:
            print("Running DAST scan with URL:", dast_url)
            resp = requests.post('http://localhost:8000/scan', json={"url": dast_url})
            if resp.status_code != 200:
                return ("dast", None)
            scan_id = resp.json().get("scan_id")
            
            
            # Poll for status (simple polling, can be improved)
            # import time
            # status = None
            # for _ in range(30):  # Poll up to 30 times (about 30 seconds)
            #     status_resp = requests.get(f"http://localhost:8000/scan/{scan_id}/status", timeout=5)
            #     if status_resp.status_code == 200:
            #         status = status_resp.json().get("status")
            #         if status == "completed":
            #             break
            #     time.sleep(1)
            # # Optionally, you can fetch results here if needed
            print("DAST scan completed with ID:", scan_id)
            return ("dast", scan_id)
        except Exception as e:
            return ("dast", None)

    # Step 4: Run selected scans in parallel
    scan_map = {
        'threat_modeling': run_threat_modeling,
        'sast': run_sast,
        'dast': run_dast,
        # 'sca': run_sca,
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
            info_ref = Info.objects(id=info_id).first()
            if scan_name == 'threat_modeling':
                info_scan.tm_info_id = info_ref
            elif scan_name == 'sast':
                info_scan.sast_info_id = info_ref
            elif scan_name == 'dast':
                info_scan.dast_info_id = info_ref
            # Add more assignments for 'sca' and 'dast' if implemented

    # Step 5: Update InfoScan entry with info_ids
    info_scan.save()
    return jsonify({
        "message": "Pipeline executed",
        "info_scan_id": info_scan_id,
        "results": results
    }), 200






# import os
# from flask import Blueprint, request, jsonify, current_app
# from services.file_selection import download_github_repo
# from services.yaml_generation import yaml_main
# from services.sast import analyze_files
# from mongomodels import InfoScan, Actor, Info
# from datetime import datetime, timezone, timedelta
# import pytz
# from concurrent.futures import ThreadPoolExecutor, as_completed
# from uuid import uuid4

# pipeline_bp = Blueprint('pipeline', __name__, url_prefix='/api')

# @pipeline_bp.route('/analysis/all', methods=['POST'])
# def api():
#     data = request.json

#     repo_URL = data.get('repo_URL')
#     actor_id = data.get('actor_id')
#     scan_type = data.get('scan_type', [])

#     # Step 1: Create blank InfoScan entry
#     now_utc = datetime.now(timezone.utc)
#     IST = pytz.timezone('Asia/Kolkata')
#     if os.path.exists("/.dockerenv"):
#         date = now_utc.astimezone(IST) + timedelta(minutes=20)
#     else:
#         date = now_utc.astimezone(IST)

#     info_scan_id = str(uuid4())
#     actor_ref = Actor.objects(id=actor_id).first()
#     info_scan = InfoScan(
#         id=info_scan_id,
#         date=date,
#         actor_id=actor_ref,
#         sast_info_id=None,
#         tm_info_id=None,
#         dast_info_id=None,
#         sca_info_id=None
#     )
#     info_scan.save()

#     repo_data = download_github_repo(repo_URL, actor_id=actor_id)

#     def run_threat_modeling():
#         yaml_main(
#             repo_data['selected_files'],
#             repo_data['codebase_path'],
#             actor_id,
#             info_scan_id  # Pass InfoScan ID
#         )
#         # Info creation and InfoScan update handled in yaml_generation
#         return ('threat_modeling', info_scan_id)

#     def run_sast():
#         analyze_files(
#             repo_data['selected_files'],
#             repo_data['codebase_path'],
#             actor_id,
#             info_scan_id  # Pass InfoScan ID
#         )
#         # Info creation and InfoScan update handled in sast
#         return ('sast', info_scan_id)

#     # Step 4: Run selected scans in parallel
#     scan_map = {
#         'threat_modeling': run_threat_modeling,
#         'sast': run_sast,
#         # 'sca': run_sca,
#         # 'dast': run_dast,
#     }

#     futures = {}
#     results = {}

#     with ThreadPoolExecutor() as executor:
#         for scan in scan_type:
#             if scan in scan_map:
#                 futures[executor.submit(scan_map[scan])] = scan

#         for future in as_completed(futures):
#             scan_name, info_id = future.result()
#             results[scan_name] = info_id
#             info_ref = Info.objects(id=info_id).first()
#             if scan_name == 'threat_modeling':
#                 info_scan.tm_info_id = info_ref
#             elif scan_name == 'sast':
#                 info_scan.sast_info_id = info_ref
#             # Add more assignments for 'sca' and 'dast' if implemented

#     # Step 5: Update InfoScan entry with info_ids
#     info_scan.save()
#     return jsonify({
#         "message": "Pipeline executed",
#         "info_scan_id": info_scan_id,
#         "results": results
#     }), 200


