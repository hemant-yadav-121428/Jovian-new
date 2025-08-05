## TODO : Route realted to sast 1. Get SAST analysis by info id 
import traceback
from flask import Blueprint, request, jsonify
from utils.auth import jwt_required
from utils.config import Config
from utils.mongo import get_mongo_collection
from bson import json_util
import json



sast_bp = Blueprint('sast', __name__, url_prefix='/api')

## Get reports by ID

@sast_bp.route('/sast/by-info/<info_id>', methods=['GET'])
def get_sast_by_info(info_id):
    try:
        try:
            collection = get_mongo_collection("sast_report")
            data = collection.find_one({"info_id":info_id})
            Config.logger.info(f"Data fetched successfuly")
            if not data:
                return jsonify({"error": "No report found for this info_id"}), 404
            return jsonify(json.loads(json_util.dumps(data))), 200
        except Exception as e:
            Config.logger.error(f"Error fetching the file in Mongo: {str(e)}")
            Config.logger.error(f"Stack trace: {traceback.format_exc()}")
            raise
        
    except Exception as e:
        Config.logger.error("Error in get_sast_by_info: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500

@sast_bp.route('/sast/update/comment/<info_id>', methods=['PATCH'])
def update_sast_vuln(info_id):
    try:
        data = request.json
        print("Received PATCH data:", data)  # Add this line
        vuln_id = data.get("vulnerability_id")
        comment = data.get("comment")
        review_status = data.get("review_status")

        if not info_id or not vuln_id:
            return jsonify({"error": "Missing info_id or vulnerability_id"}), 400

        update_fields = {}
        if comment is not None:
            update_fields["reports.$[].vulnerabilities.$[v].comment"] = comment
        if review_status is not None:
            update_fields["reports.$[].vulnerabilities.$[v].review_status"] = review_status

        if not update_fields:
            return jsonify({"error": "No update fields provided"}), 400

        collection = get_mongo_collection("sast_report")
        print("Update fields:", update_fields)  # Add this line
        print("Array filters:", [{"v.id": vuln_id}])  # Add this line
        result = collection.update_one(
            {"info_id": info_id},
            {"$set": update_fields},
            array_filters=[{"v.id": vuln_id}]
        )

        if result.modified_count == 0:
            return jsonify({"message": "No document updated"}), 404

        return jsonify({"message": "Vulnerability updated successfully"}), 200

    except Exception as e:
        Config.logger.error("Error in update_sast_vuln: %s", str(e))
        Config.logger.error("Traceback:\n%s", traceback.format_exc())
        return jsonify({"error": "Internal server error"}), 500
