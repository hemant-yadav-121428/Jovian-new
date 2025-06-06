from flask import Blueprint, request, jsonify
from models import Info, InfoActor, InfoSummaryDto, Threat, ThreatDiagram
from auth_utils import jwt_required
import logging

info_bp = Blueprint('info', __name__, url_prefix='/api')
logger = logging.getLogger("jovian_backend")

@info_bp.route('/Infoes/by-actor/<actor_id>', methods=['GET'])
@jwt_required
def get_infos_by_actor(actor_id):
    try:
        info_actors = (
            InfoActor.query
            .filter_by(actor_id=actor_id)
            .join(Info, InfoActor.info_id == Info.id)
            .all()
        )
        infos = []
        for ia in info_actors:
            info = Info.query.get(ia.info_id)
            if info:
                dto = InfoSummaryDto(info)
                infos.append(dto.to_dict())
        return jsonify({"data": infos}), 200
    except Exception as e:
        logger.error("Error in get_infos_by_actor: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500

@info_bp.route('/Infoes/threat-details/<info_id>', methods=['GET'])
@jwt_required
def get_threat_details_by_info_id(info_id):
    info = Info.query.get(info_id)
    threats = Threat.query.filter_by(info_id=info_id).all()
    if not info:
        logger.warning("Info not found for id: %s", info_id)
        return jsonify({"message": "Info not found"}), 404
    return jsonify({
        "info": info.to_dict(),
        "threats": [t.to_dict() for t in threats]
    }), 200
