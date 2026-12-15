from flask import Blueprint, request, jsonify
from models import ThreatReport, ThreatStatusEnum
from utils.auth import jwt_required
from utils.access import forbid_unless_owner
from utils.config import Config
import base64

threat_bp = Blueprint('threat', __name__, url_prefix='/api')


@threat_bp.route('/Threats/<info_id>/<threat_name>', methods=['GET'])
@jwt_required
def get_threat_by_info_id_and_name(info_id, threat_name):
    denied = forbid_unless_owner(info_id)
    if denied:
        return denied
    report = ThreatReport.objects(info_id=info_id).first()
    if not report:
        Config.logger.warning("ThreatReport not found for info_id: %s", info_id)
        return jsonify({"message": "ThreatReport not found"}), 404
    threat = next((t for t in report.threats if t.name == threat_name), None)
    if not threat:
        Config.logger.warning("Threat not found: %s in info_id: %s", threat_name, info_id)
        return jsonify({"message": "Threat not found"}), 404
    threat_dict = threat.to_mongo().to_dict()
    # Convert enums to their values
    if 'risk' in threat_dict and threat_dict['risk']:
        threat_dict['risk'] = threat.risk.value
    if 'status' in threat_dict and threat_dict['status']:
        threat_dict['status'] = threat.status.value
    return jsonify(threat_dict), 200


@threat_bp.route('/Threats/update/<info_id>', methods=['PATCH'])
@jwt_required
def update_threat_by_info_id_and_scan_id(info_id):
    denied = forbid_unless_owner(info_id)
    if denied:
        return denied
    try:
        data = request.get_json(silent=True) or {}
        scan_id = data.get("scan_id")
        comment = data.get("comment")
        status = data.get("status")

        if not scan_id:
            return jsonify({"error": "scan_id is required"}), 400

        update_fields = {}
        if comment is not None:
            update_fields["threats.$[t].comment"] = comment
        if status is not None:
            if status not in {s.value for s in ThreatStatusEnum}:
                return jsonify({"error": "Invalid status"}), 400
            update_fields["threats.$[t].status"] = status

        if not update_fields:
            return jsonify({"error": "Nothing to update"}), 400

        result = ThreatReport._get_collection().update_one(
            {"info_id": info_id},
            {"$set": update_fields},
            array_filters=[{"t.scan_id": scan_id}]
        )

        if result.modified_count == 0:
            return jsonify({"message": "No threat updated"}), 404

        return jsonify({"message": "Threat updated successfully"}), 200

    except Exception as e:
        Config.logger.error("Error updating threat by scan_id: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500



@threat_bp.route('/Threat-diagram/<info_id>', methods=['GET'])
@jwt_required
def get_threat_diagram_by_info_id(info_id):
    denied = forbid_unless_owner(info_id)
    if denied:
        return denied
    report = ThreatReport.objects(info_id=info_id).first()
    if not report:
        Config.logger.warning("ThreatReport not found for info_id: %s", info_id)
        return jsonify({"message": "Not found"}), 404

    try:
        sequence_diagram_b64 = None
        flow_diagram_b64 = None

        if report.sequence_diagram:
            sequence_diagram_b64 = base64.b64encode(report.sequence_diagram).decode('utf-8')

        if report.flow_diagram:
            flow_diagram_b64 = base64.b64encode(report.flow_diagram).decode('utf-8')

        return jsonify({
            "id": str(report.id),
            "info_id": str(report.info_id.id) if report.info_id else None,
            "sequence_diagram": sequence_diagram_b64,
            "flow_diagram": flow_diagram_b64
        }), 200

    except Exception as e:
        Config.logger.error("Error processing diagram data: %s", str(e))
        return jsonify({"error": "Failed to process diagram data"}), 500
