import os
from pymongo import MongoClient
from mongoengine import connect
from dotenv import load_dotenv

load_dotenv()

DB_NAME = os.getenv("MONGODB_DB", "Jovian")
MONGO_HOST = os.getenv("MONGODB_HOST", "mongo")
MONGO_PORT = os.getenv("MONGODB_PORT", "27017")
MONGO_URI = f"mongodb://{MONGO_HOST}:{MONGO_PORT}/"

def get_mongo_collection(collection_name):
    client = MongoClient(MONGO_URI)
    db = client[DB_NAME]
    return db[collection_name]

def mongoengine_connect():
    connect(DB_NAME, host=MONGO_URI)