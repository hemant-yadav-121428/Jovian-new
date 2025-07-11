import os
from bson import ObjectId
from flask import jsonify
from pymongo import MongoClient
from dotenv import load_dotenv
from utils.config import Config
import traceback

load_dotenv()

def get_mongo_collection():
    uri = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")
    db_name = os.getenv("MONGODB_DB", "temp1")
    collection_name = os.getenv("MONGODB_COLLECTION", "vulnerability_reports2")
    client = MongoClient(uri)
    db = client[db_name]
    return db[collection_name]

def save_vulnerability_report(document):
    try:
        collection = get_mongo_collection()
        result = collection.insert_one(document)
        Config.logger.info(f"Inserted document ID: {result.inserted_id}")
        return str(result.inserted_id)
    except Exception as e:
        Config.logger.error(f"Error storing the file in Mongo: {str(e)}")
        Config.logger.error(f"Stack trace: {traceback.format_exc()}")
        raise

def get_sast_report_by_info_id(info_id):
    try:
        collection = get_mongo_collection()
        data = collection.find_one({"infoId":info_id})
        Config.logger.info(f"Data fetched successfyly")
        return data
    except Exception as e:
        Config.logger.error(f"Error fetching the file in Mongo: {str(e)}")
        Config.logger.error(f"Stack trace: {traceback.format_exc()}")
        raise


def update_sast_vulnerability(info_id,data):
    try:
        print
        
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
        collection = get_mongo_collection()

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
