from flask import Blueprint, request, jsonify
from models import Threat, ThreatDiagram, db
from utils.auth import jwt_required
from utils.config import Config
import base64

threat_bp = Blueprint('threat', __name__, url_prefix='/api')


@threat_bp.route('/Threats/<threat_id>', methods=['GET'])
@jwt_required
def get_threat_by_id(threat_id):
    threat = Threat.query.get(threat_id)
    if not threat:
        Config.Config.logger.warning("Threat not found: %s", threat_id)
        return jsonify({"message": "Threat not found"}), 404
    return jsonify(threat.to_dict()), 200

@threat_bp.route('/Threats/<threat_id>', methods=['PUT'])
@jwt_required
def update_threat_by_id(threat_id):
    threat = Threat.query.get(threat_id)
    if not threat:
        Config.logger.warning("Threat not found for update: %s", threat_id)
        return jsonify({"message": "Threat not found"}), 404

    data = request.json
    if 'status' in data:
        threat.status = data['status']
    if 'justification' in data:
        threat.justification = data['justification']
    db.session.commit()
    Config.logger.info("Threat updated: %s", threat_id)
    return jsonify(threat.to_dict()), 200


@threat_bp.route('/Threat-diagram/<info_id>', methods=['GET'])
@jwt_required
def get_threat_diagram_by_info_id(info_id):
    diagram = ThreatDiagram.query.filter_by(info_id=info_id).first()
    if not diagram:
        Config.logger.warning("Threat diagram not found for info_id: %s", info_id)
        return jsonify({"message": "Not found"}), 404

    try:
        sequence_diagram_b64 = None
        flow_diagram_b64 = None

        # Encode raw binary data directly to base64
        if diagram.sequence_diagram:
            sequence_diagram_b64 = base64.b64encode(diagram.sequence_diagram).decode('utf-8')

        if diagram.flow_diagram:
            flow_diagram_b64 = base64.b64encode(diagram.flow_diagram).decode('utf-8')

        return jsonify({
            "id": str(diagram.id),
            "info_id": str(diagram.info_id),
            "sequence_diagram": sequence_diagram_b64,
            "flow_diagram": flow_diagram_b64
        }), 200

    except Exception as e:
        Config.logger.error("Error processing diagram data: %s", str(e))
        return jsonify({"error": "Failed to process diagram data"}), 500
