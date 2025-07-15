from flask import Blueprint, request, jsonify
from models import Info, InfoActor, InfoSummaryDto, Threat, ThreatDiagram
from utils.auth import jwt_required
from utils.config import Config

info_bp = Blueprint('info', __name__, url_prefix='/api')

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
        Config.logger.error("Error in get_infos_by_actor: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500

@info_bp.route('/Infoes/threat-details/<info_id>', methods=['GET'])
@jwt_required
def get_threat_details_by_info_id(info_id):
    info = Info.query.get(info_id)
    threats = Threat.query.filter_by(info_id=info_id).all()
    if not info:
        Config.logger.warning("Info not found for id: %s", info_id)
        return jsonify({"message": "Info not found"}), 404
    return jsonify({
        "info": info.to_dict(),
        "threats": [t.to_dict() for t in threats]
    }), 200

@info_bp.route('/InfoScan/by-actor/<actor_id>', methods=['GET'])
def get_info_scans_by_actor(actor_id):
    from models import Info_scan, Info
    try:
        info_scans = Info_scan.query.filter_by(actor_id=actor_id).all()
        result = []
        for scan in info_scans:
            scan_dict = scan.to_dict()
            # Fetch and add detailed info for each scan type if present
            for key in ['sast_info_id', 'tm_info_id', 'dast_info_id', 'sca_info_id']:
                info_id = getattr(scan, key)
                
                if info_id:
                    print(f"Fetching info for {key}: {info_id}")
                    
                    info_obj = Info.query.get(info_id)
                    scan_dict[key.replace('_id', '')] = info_obj.to_dict() if info_obj else None
                else:
                    scan_dict[key.replace('_id', '')] = None
            result.append(scan_dict)
        return jsonify({'data': result}), 200
    except Exception as e:
        Config.logger.error("Error in get_info_scans_by_actor: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500
    
