from flask import Blueprint, request, jsonify
from models import Threat, ThreatDiagram, db
from auth_utils import jwt_required
import logging
import base64

threat_bp = Blueprint('threat', __name__, url_prefix='/api')
logger = logging.getLogger("jovian_backend")

@threat_bp.route('/Threats/<threat_id>', methods=['GET'])
@jwt_required
def get_threat_by_id(threat_id):
    threat = Threat.query.get(threat_id)
    if not threat:
        logger.warning("Threat not found: %s", threat_id)
        return jsonify({"message": "Threat not found"}), 404
    return jsonify(threat.to_dict()), 200

@threat_bp.route('/Threats/<threat_id>', methods=['PUT'])
@jwt_required
def update_threat_by_id(threat_id):
    threat = Threat.query.get(threat_id)
    if not threat:
        logger.warning("Threat not found for update: %s", threat_id)
        return jsonify({"message": "Threat not found"}), 404

    data = request.json
    if 'Status' in data:
        threat.status = data['Status']
    if 'Justification' in data:
        threat.justification = data['Justification']
    db.session.commit()
    logger.info("Threat updated: %s", threat_id)
    return jsonify(threat.to_dict()), 200

@threat_bp.route('/Threat-diagram/<info_id>', methods=['GET'])
@jwt_required
def get_threat_diagram_by_info_id(info_id):
    diagram = ThreatDiagram.query.filter_by(info_id=info_id).first()
    if not diagram:
        logger.warning("Threat diagram not found for info_id: %s", info_id)
        return jsonify({"message": "Not found"}), 404

    try:
        sequence_diagram_b64 = None
        flow_diagram_b64 = None

        if diagram.sequence_diagram:
            sequence_hex = diagram.sequence_diagram
            if isinstance(sequence_hex, bytes):
                sequence_hex = sequence_hex.decode('utf-8')
            sequence_bytes = bytes.fromhex(sequence_hex)
            sequence_diagram_b64 = base64.b64encode(sequence_bytes).decode('utf-8')

        if diagram.flow_diagram:
            flow_hex = diagram.flow_diagram
            if isinstance(flow_hex, bytes):
                flow_hex = flow_hex.decode('utf-8')
            flow_bytes = bytes.fromhex(flow_hex)
            flow_diagram_b64 = base64.b64encode(flow_bytes).decode('utf-8')

        return jsonify({
            "ID": str(diagram.id),
            "InfoID": str(diagram.info_id),
            "SequenceDiagram": sequence_diagram_b64,
            "FlowDiagram": flow_diagram_b64
        }), 200

    except Exception as e:
        logger.error("Error processing diagram data: %s", str(e))
        return jsonify({"error": "Failed to process diagram data"}), 500