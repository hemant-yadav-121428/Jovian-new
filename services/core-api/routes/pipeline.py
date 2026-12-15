from concurrent.futures import ThreadPoolExecutor, as_completed
import os
import json
from uuid import uuid4
from flask import Blueprint, request, jsonify
import requests
# MODIFIED: Changed the import to the new generic download function
from services.file_selection import download_git_repo, save_zip
from services.yaml_generation import yaml_main
from services.sast import analyze_files
from models import Actor, Info, InfoScan, InfoStatusEnum
from utils.auth import jwt_required, current_actor_id
from utils.config import Config
from datetime import datetime, timedelta, timezone
from werkzeug.datastructures import FileStorage
from pathlib import Path

# IST timezone (UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))

pipeline_bp = Blueprint('pipeline', __name__, url_prefix='/api')

VALID_SCAN_TYPES = {'sast', 'threat_modeling', 'dast', 'sca'}
DAST_SERVICE_URL = os.getenv('DAST_SERVICE_URL', 'http://dast:8000').rstrip('/')
SCA_SERVICE_URL = os.getenv('SCA_SERVICE_URL', 'http://sca:9000').rstrip('/')


@pipeline_bp.route('/analysis/all', methods=['POST'])
@jwt_required
def api():
    # The scan owner always comes from the token, never from the request.
    actor_id = current_actor_id()
    # Accept both JSON and multipart/form-data
    content_type = request.headers.get('Content-Type', '')
    is_multipart = content_type.startswith('multipart/form-data')

    if is_multipart:
        form = request.form.to_dict()
        files = request.files
        # Parse fields
        repo_URL = form.get('repo_URL')
        sast_repo_URL = form.get('sast_repo_URL')
        dast_url = form.get('dast_url')
        # Access token is now used for private GitHub/GitLab repos
        access_token = form.get('access_token')
        sast_access_token = form.get('sast_access_token')
        try:
            scan_type = json.loads(form.get('scan_type', '[]'))
        except Exception:
            scan_type = []
        # Files
        repo_zip_file: FileStorage | None = files.get('file')
        sast_file: FileStorage | None = files.get('sast_file')
        sca_file: FileStorage | None = files.get('sca_file')
    else:
        data = request.json or {}
        repo_URL = data.get('repo_URL')
        sast_repo_URL = data.get('sast_repo_URL')
        scan_type = data.get('scan_type', [])
        dast_url = data.get('dast_url')
        access_token = data.get('access_token') # Also get token from JSON body
        sast_access_token = data.get('sast_access_token')
        repo_zip_file = None
        sast_file = None
        sca_file = None

    if not isinstance(scan_type, list) or not scan_type or not set(scan_type) <= VALID_SCAN_TYPES:
        return jsonify({"error": f"scan_type must be a non-empty list of {sorted(VALID_SCAN_TYPES)}"}), 400
    if 'dast' in scan_type and not dast_url:
        return jsonify({"error": "dast_url is required for DAST scans"}), 400
    Config.logger.info("Pipeline requested by %s: %s", actor_id, scan_type)

    info_scan_id = str(uuid4())
    actor_ref = Actor.objects(id=actor_id).first()
    temp_dirs = set()

    try:
        requires_repo_artifact = ('sast' in scan_type) or ('threat_modeling' in scan_type)

        def register_data_path(data):
            if not data:
                return
            codebase_path = data.get('codebase_path')
            if not codebase_path:
                return
            temp_dirs.add(str(Path(codebase_path).parent))

        def prepare_zip_workspace(zip_bytes: bytes | None, label: str, source_name: str):
            if not zip_bytes:
                return None
            workspace_id = f"{label}_{uuid4().hex[:8]}"
            data = save_zip(
                zip_bytes,
                actor_id=actor_id,
                workspace_id=workspace_id,
                source_name=source_name
            )
            register_data_path(data)
            return data

        def prepare_repo_workspace(url: str | None, token: str | None, label: str):
            if not url:
                return None
            workspace_id = f"{label}_{uuid4().hex[:8]}"
            data = download_git_repo(
                url,
                access_token=token,
                actor_id=actor_id,
                workspace_id=workspace_id
            )
            register_data_path(data)
            return data

        repo_zip_name = repo_zip_file.filename if repo_zip_file else None
        primary_zip_bytes = repo_zip_file.read() if repo_zip_file and requires_repo_artifact else None

        sast_zip_name = sast_file.filename if sast_file else None
        sast_zip_bytes = sast_file.read() if sast_file and 'sast' in scan_type else None

        tm_repo_url = repo_URL

        if 'threat_modeling' in scan_type and not (tm_repo_url or primary_zip_bytes):
            raise ValueError("Repository URL or ZIP upload is required for Threat Modeling scans.")

        if 'sast' in scan_type and not (sast_repo_URL or repo_URL or primary_zip_bytes or sast_zip_bytes):
            raise ValueError("Repository URL or ZIP upload is required for SAST scans.")

        tm_repo_data = None
        if 'threat_modeling' in scan_type:
            if primary_zip_bytes:
                tm_repo_data = prepare_zip_workspace(
                    primary_zip_bytes,
                    'tm_upload',
                    repo_zip_name or 'uploaded-archive'
                )
            else:
                tm_repo_data = prepare_repo_workspace(tm_repo_url, access_token, 'tm_repo')

        sast_repo_data = None
        if 'sast' in scan_type:
            if sast_zip_bytes:
                sast_repo_data = prepare_zip_workspace(
                    sast_zip_bytes,
                    'sast_upload',
                    sast_zip_name or 'sast-upload'
                )
            elif sast_repo_URL:
                token_for_sast = sast_access_token or access_token
                sast_repo_data = prepare_repo_workspace(sast_repo_URL, token_for_sast, 'sast_repo')
            elif primary_zip_bytes:
                sast_repo_data = prepare_zip_workspace(
                    primary_zip_bytes,
                    'shared_upload_copy',
                    repo_zip_name or 'uploaded-archive'
                )
            else:
                token_for_sast = sast_access_token or access_token
                sast_repo_data = prepare_repo_workspace(repo_URL, token_for_sast, 'shared_repo_copy')

        def repo_label(source_url: str | None, uploaded_name: str | None, default: str = "N/A") -> str:
            if source_url:
                return source_url
            if uploaded_name:
                return uploaded_name
            return default

        tm_repo_label = repo_label(tm_repo_url, repo_zip_name, "uploaded-archive") if 'threat_modeling' in scan_type else None
        if 'sast' in scan_type:
            sast_repo_label = repo_label(
                sast_repo_URL,
                sast_zip_name,
                repo_label(repo_URL, repo_zip_name, "uploaded-archive")
            )
        else:
            sast_repo_label = None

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
            data = sast_repo_data
            if not data:
                raise ValueError("Repository data missing for SAST scan.")
            codebase_path = Path(data['codebase_path'])
            analyze_files(
                data['selected_files'],
                codebase_path,
                actor_id,
                info_scan_id,
                sast_repo_label,
                data.get('repo_name')
            )
            return ('sast', info_scan_id)

        def run_threat_modeling():
            data = tm_repo_data
            if not data:
                raise ValueError("Repository data missing for Threat Modeling scan.")
            codebase_path = Path(data['codebase_path'])
            yaml_main(
                data['selected_files'],
                codebase_path,
                actor_id,
                info_scan_id,
                tm_repo_label,
                data.get('repo_name')
            )
            return ('threat_modeling', info_scan_id)

        def run_dast():
            try:
                Config.logger.info("Running DAST scan for %s", dast_url)
                resp = requests.post(
                    f'{DAST_SERVICE_URL}/scan',
                    json={"url": dast_url, "info_scan_id": info_scan_id},
                    timeout=120
                )
                if resp.status_code != 200:
                    Config.logger.error("DAST service error %s: %s", resp.status_code, resp.text[:500])
                    return ("dast", None)
                return ("dast", info_scan_id)
            except Exception as e:
                Config.logger.error("DAST scan error: %s", e)
                return ("dast", None)

        def run_sca():
            try:
                if not sca_file:
                    Config.logger.warning("SCA requested but no sca_file uploaded")
                    return ("sca", None)

                Config.logger.info("Running SCA scan for %s", sca_file.filename)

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
                    f"{SCA_SERVICE_URL}/upload",
                    files=files_payload,
                    data=data_payload,
                    timeout=600
                )

                if resp.status_code != 200:
                    Config.logger.error("SCA service error %s: %s", resp.status_code, resp.text[:500])
                    return ("sca", None)

                # FIXED: The original code returned 'info_id', which was not defined here.
                # Changed to 'info_scan_id' for consistency with other runner functions.
                return ("sca", info_scan_id)
            except Exception as e:
                Config.logger.error("SCA scan error: %s", e)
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

    except ValueError as e:
        Config.logger.warning("Pipeline rejected: %s", e)
        return jsonify({
            "message": "Pipeline execution failed",
            "info_scan_id": info_scan_id,
            "error": str(e)
        }), 400

    except Exception:
        Config.logger.exception("Pipeline execution failed")
        return jsonify({
            "message": "Pipeline execution failed",
            "info_scan_id": info_scan_id,
            "error": "Internal server error"
        }), 500

    finally:
        # Cleanup after everything
        try:
            import shutil
            for temp_dir in temp_dirs:
                abs_dir = os.path.abspath(temp_dir)
                if os.path.exists(abs_dir):
                    shutil.rmtree(abs_dir, ignore_errors=True)
        except Exception as cleanup_err:
            Config.logger.error("Workspace cleanup failed: %s", cleanup_err)