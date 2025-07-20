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
            collection = get_mongo_collection("SAST_Reports")
            data = collection.find_one({"infoId":info_id})
            Config.logger.info(f"Data fetched successfuly")
            if not data:
                return jsonify({"error": "No report found for this info_id"}), 404
            return jsonify(json.loads(json_util.dumps(data))), 200
        except Exception as e:
            Config.logger.error(f"Error fetching the file in Mongo: {str(e)}")
            Config.logger.error(f"Stack trace: {traceback.format_exc()}")
        raise
        if not data:
            return jsonify({"error": "No report found for this info_id"}), 404
        # Use bson.json_util to handle ObjectId and other BSON types
        return jsonify(json.loads(json_util.dumps(data))), 200
    except Exception as e:
        Config.logger.error("Error in get_sast_by_info: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500
    

@sast_bp.route('/sast/update/comment/<info_id>', methods=['PATCH'])
def update_sast_vuln(info_id):
    try:
        data = request.json
        try:
            # Required fields
            filename = data.get("filename")
            vuln_id = data.get("vulnerability_id")

            # Optional update fields
            comment = data.get("comment")
            review_status = data.get("review_status")

            # Input validation
            if not info_id or not filename or not vuln_id:
                return jsonify({"error": "Missing _id, filename or vulnerability_id"}), 400

            update_fields = {}
            if comment is not None:
                update_fields["content.files.$[file].report.vulnerabilities.$[vuln].comment"] = comment
            if review_status is not None:
                update_fields["content.files.$[file].report.vulnerabilities.$[vuln].review_status"] = review_status

            if not update_fields:
                return jsonify({"error": "No fields to update"}), 400

            # Perform update
            collection = get_mongo_collection("SAST_Reports")

            result = collection.update_one(
                {"infoId": info_id},
                {"$set": update_fields},
                array_filters=[
                    {"file.filename": filename},
                    {"vuln.id": vuln_id}
                ]
            )
            if result.modified_count == 0:
                    return jsonify({"message": "No document updated"}), 404

            return jsonify({"message": "Vulnerability updated successfully"}), 200

        except Exception as e:
            Config.logger.error(f"Error Updating the file in Mongo: {str(e)}")
            Config.logger.error(f"Stack trace: {traceback.format_exc()}")
            raise

    except Exception as e:
        Config.logger.error("Error in update_sast_vuln: %s", str(e))
        return jsonify({"error": "Internal server error"}), 500
        
