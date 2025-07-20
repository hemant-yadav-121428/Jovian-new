from flask import Blueprint, request, jsonify
from mongomodels import ThreatReport
from utils.auth import jwt_required
from utils.config import Config
import base64

threat_bp = Blueprint('threat', __name__, url_prefix='/api')


@threat_bp.route('/Threats/<info_id>/<threat_name>', methods=['GET'])
@jwt_required
def get_threat_by_info_id_and_name(info_id, threat_name):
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


@threat_bp.route('/Threats/<info_id>/<threat_name>', methods=['PUT'])
@jwt_required
def update_threat_by_info_id_and_name(info_id, threat_name):
    report = ThreatReport.objects(info_id=info_id).first()
    if not report:
        Config.logger.warning("ThreatReport not found for update: %s", info_id)
        return jsonify({"message": "ThreatReport not found"}), 404
    threat = next((t for t in report.threats if t.name == threat_name), None)
    if not threat:
        Config.logger.warning("Threat not found for update: %s in info_id: %s", threat_name, info_id)
        return jsonify({"message": "Threat not found"}), 404

    data = request.json
    if 'status' in data:
        threat.status = data['status']
    if 'justification' in data:
        threat.justification = data['justification']
    report.save()
    threat_dict = threat.to_mongo().to_dict()
    if 'risk' in threat_dict and threat_dict['risk']:
        threat_dict['risk'] = threat.risk.value
    if 'status' in threat_dict and threat_dict['status']:
        threat_dict['status'] = threat.status.value
    Config.logger.info("Threat updated: %s in info_id: %s", threat_name, info_id)
    return jsonify(threat_dict), 200


@threat_bp.route('/Threat-diagram/<info_id>', methods=['GET'])
@jwt_required
def get_threat_diagram_by_info_id(info_id):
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
