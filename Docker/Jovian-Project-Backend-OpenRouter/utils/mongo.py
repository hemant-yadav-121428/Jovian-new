import os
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
