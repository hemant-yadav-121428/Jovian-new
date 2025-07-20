from flask import Blueprint, request, jsonify
from mongomodels import Info, InfoScan, ThreatReport
from utils.auth import jwt_required
from utils.config import Config

info_bp = Blueprint('info', __name__, url_prefix='/api')

@info_bp.route('/Infoes/by-actor/<actor_id>', methods=['GET'])
@jwt_required
def get_infos_by_actor(actor_id):
    try:
        info_scans = InfoScan.objects(actor_id=actor_id)
        infos = []
        for scan in info_scans:
            for info_obj in [scan.sast_info_id, scan.tm_info_id, scan.dast_info_id, scan.sca_info_id]:
                if info_obj:
                    dto = {
                        "id": info_obj.id,
                        "name": info_obj.name,
                        "repo_name": info_obj.repo_name,
                        "scan_date": info_obj.scan_date.isoformat() if info_obj.scan_date else None,
                        "is_updated": info_obj.is_updated,
                        "is_deleted": info_obj.is_deleted,
                        "updated_on": info_obj.updated_on.isoformat() if info_obj.updated_on else None,
                        "deleted_on": info_obj.deleted_on.isoformat() if info_obj.deleted_on else None,
                        "status": info_obj.status.value if info_obj.status else None
                    }
                    infos.append(dto)
        return jsonify({"data": infos}), 200
    except Exception as e:
        Config.logger.error("Error in get_infos_by_actor: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500

@info_bp.route('/Infoes/threat-details/<info_id>', methods=['GET'])
@jwt_required
def get_threat_details_by_info_id(info_id):
    info = Info.objects(id=info_id).first()
    threat_report = ThreatReport.objects(info_id=info_id).first()
    if not info:
        Config.logger.warning("Info not found for id: %s", info_id)
        return jsonify({"message": "Info not found"}), 404
    threats = []
    if threat_report and threat_report.threats:
        for t in threat_report.threats:
            threats.append({
                "name": t.name,
                "scan_id": t.scan_id,
                "threat_title": t.threat_title,
                "threat_description": t.threat_description,
                "categories": t.categories,
                "remediation": t.remediation,
                "threat_date": t.threat_date.isoformat() if t.threat_date else None,
                "justification": t.justification,
                "risk": t.risk.value if t.risk else None,
                "status": t.status.value if t.status else None,
                "comment": t.comment
            })
    return jsonify({
        "info": info.to_mongo().to_dict(),
        "threats": threats
    }), 200

@info_bp.route('/InfoScan/by-actor/<actor_id>', methods=['GET'])
def get_info_scans_by_actor(actor_id):
    try:
        info_scans = InfoScan.objects(actor_id=actor_id)
        result = []
        for scan in info_scans:
            scan_dict = {
                "id": scan.id,
                "date": scan.date.isoformat() if scan.date else None,
                "actor_id": str(scan.actor_id.id) if scan.actor_id else None,
                "sast_info_id": str(scan.sast_info_id.id) if scan.sast_info_id else None,
                "tm_info_id": str(scan.tm_info_id.id) if scan.tm_info_id else None,
                "dast_info_id": str(scan.dast_info_id.id) if scan.dast_info_id else None,
                "sca_info_id": str(scan.sca_info_id.id) if scan.sca_info_id else None
            }
            # Fetch and add detailed info for each scan type if present
            for key in ['sast_info_id', 'tm_info_id', 'dast_info_id', 'sca_info_id']:
                info_id = scan_dict[key]
                if info_id:
                    info_obj = Info.objects(id=info_id).first()
                    scan_dict[key.replace('_id', '')] = info_obj.to_mongo().to_dict() if info_obj else None
                else:
                    scan_dict[key.replace('_id', '')] = None
            result.append(scan_dict)
        return jsonify({'data': result}), 200
    except Exception as e:
        Config.logger.error("Error in get_info_scans_by_actor: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500

