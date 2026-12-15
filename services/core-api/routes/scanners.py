"""Authenticated proxy to the internal SCA and DAST services.

The scanner services are not published to the host; the browser reaches their
results only through these routes, which enforce login and ownership.
"""
import os

import requests
from flask import Blueprint, Response, jsonify, stream_with_context

from utils.access import actor_owns_artifact, forbid_unless_owner
from utils.auth import current_actor_id, jwt_required
from utils.config import Config

scanners_bp = Blueprint("scanners", __name__, url_prefix="/api")

DAST_SERVICE_URL = os.getenv("DAST_SERVICE_URL", "http://dast:8000").rstrip("/")
SCA_SERVICE_URL = os.getenv("SCA_SERVICE_URL", "http://sca:9000").rstrip("/")
_TIMEOUT = 30
_PASSTHROUGH_HEADERS = ("Content-Type", "Content-Disposition", "Content-Length")


def _relay_json(url: str):
    try:
        resp = requests.get(url, headers={"accept": "application/json"}, timeout=_TIMEOUT)
    except requests.RequestException as e:
        Config.logger.error("Scanner service unreachable (%s): %s", url, e)
        return jsonify({"error": "Scanner service unavailable"}), 502
    return Response(
        resp.content,
        status=resp.status_code,
        content_type=resp.headers.get("Content-Type", "application/json"),
    )


@scanners_bp.route("/dast/<info_id>", methods=["GET"])
@jwt_required
def get_dast_report(info_id):
    denied = forbid_unless_owner(info_id)
    if denied:
        return denied
    return _relay_json(f"{DAST_SERVICE_URL}/scan/{info_id}")


@scanners_bp.route("/dast/<info_id>/status", methods=["GET"])
@jwt_required
def get_dast_status(info_id):
    denied = forbid_unless_owner(info_id)
    if denied:
        return denied
    return _relay_json(f"{DAST_SERVICE_URL}/scan/{info_id}/status")


@scanners_bp.route("/sca/report/<info_id>", methods=["GET"])
@jwt_required
def get_sca_report(info_id):
    denied = forbid_unless_owner(info_id)
    if denied:
        return denied
    return _relay_json(f"{SCA_SERVICE_URL}/report/{info_id}")


@scanners_bp.route("/sca/files/<file_id>", methods=["GET"])
@jwt_required
def download_sca_file(file_id):
    if not actor_owns_artifact(current_actor_id(), file_id):
        return jsonify({"error": "Not found"}), 404
    try:
        resp = requests.get(f"{SCA_SERVICE_URL}/files/{file_id}", stream=True, timeout=_TIMEOUT)
    except requests.RequestException as e:
        Config.logger.error("SCA service unreachable: %s", e)
        return jsonify({"error": "Scanner service unavailable"}), 502
    headers = {h: resp.headers[h] for h in _PASSTHROUGH_HEADERS if h in resp.headers}
    return Response(
        stream_with_context(resp.iter_content(chunk_size=1024 * 1024)),
        status=resp.status_code,
        headers=headers,
    )
