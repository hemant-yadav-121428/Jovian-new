## TODO : Route realted to sast 1. Get SAST analysis by info id 
from flask import Blueprint, request, jsonify
from utils.auth import jwt_required
from utils.config import Config
from utils.mongo import get_sast_report_by_info_id
from bson import json_util
import json


sast_bp = Blueprint('sast', __name__, url_prefix='/api')

## Get reports by ID

@sast_bp.route('/sast/by-info/<info_id>', methods=['GET'])
def get_sast_by_info(info_id):
    try:
        data = get_sast_report_by_info_id(info_id)
        if not data:
            return jsonify({"error": "No report found for this info_id"}), 404
        # Use bson.json_util to handle ObjectId and other BSON types
        return jsonify(json.loads(json_util.dumps(data))), 200
    except Exception as e:
        Config.logger.error("Error in get_sast_by_info: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500