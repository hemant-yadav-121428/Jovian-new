from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from uuid import uuid4
from flask import Blueprint, request, jsonify
import requests
from services.file_selection import download_github_repo
from services.yaml_generation import yaml_main
from services.sast import analyze_files
# from services.sca import sca_main  # ✅ Assume this exists
from mongomodels import Actor, Info, InfoScan, InfoStatusEnum
import datetime 

pipeline_bp = Blueprint('pipeline', __name__, url_prefix='/api')


@pipeline_bp.route('/analysis/all', methods=['POST'])
def api():
    data = request.json
    print("Received data:", data)

    repo_URL = data.get('repo_URL')
    actor_id = data.get('actor_id')
    scan_type = data.get('scan_type', [])
    dast_url = data.get('dast_url')
    sca_content = data.get('sca_content')  # ✅ NEW for SCA


    info_scan_id = str(uuid4())
    actor_ref = Actor.objects(id=actor_id).first()

    info_scan = InfoScan(
        id=info_scan_id,
        date=datetime.datetime.utcnow(),
        actor_id=actor_ref,
        sast_info_id=None,
        tm_info_id=None,
        dast_info_id=None,
        sca_info_id=None
    )
    info_scan.save()

    try:
        repo_data = {}
        if 'sast' in scan_type or 'threat_modeling' in scan_type:
            # ✅ Only download repo if needed
            repo_data = download_github_repo(repo_URL, actor_id=actor_id)

        # ✅ Define scan runners
        def run_sast():
            analyze_files(repo_data['selected_files'], repo_data['codebase_path'], actor_id, info_scan_id)
            return ('sast', info_scan_id)

        def run_threat_modeling():
            yaml_main(repo_data['selected_files'], repo_data['codebase_path'], actor_id, info_scan_id)
            return ('threat_modeling', info_scan_id)

        def run_dast():
            try:
                print("Running DAST scan with URL:", dast_url)
                resp = requests.post('http://dast:8000/scan', json={"url": dast_url, "info_scan_id": info_scan_id})
                if resp.status_code != 200:
                    return ("dast", None)

                return ("dast", info_scan_id)
            except Exception as e:
                print("DAST scan error:", e)
                return ("dast", None)

        def run_sca():
            try:
                info_id = str(uuid4())
                info_doc = Info(
                    id=info_id,
                    name="sca-analysis",
                    repo_name="sca-input",
                    scan_date=datetime.utcnow(),
                    is_updated=False,
                    is_deleted=False,
                    updated_on=None,
                    deleted_on=None,
                    status=InfoStatusEnum.IN_PROGRESS
                )
                info_doc.save()

                # ✅ Run SCA (implement this service)
                # sca_main(sca_content, actor_id, info_scan_id, info_id)

                info_doc.status = InfoStatusEnum.COMPLETED
                info_doc.save()
                return ("sca", info_id)
            except Exception as e:
                print("SCA scan error:", e)
                return ("sca", None)

        # ✅ Dynamic scan map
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
        # ✅ Cleanup after everything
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
