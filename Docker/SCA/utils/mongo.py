import os
from pymongo import MongoClient
from mongoengine import connect
from dotenv import load_dotenv

load_dotenv()

DB_NAME = os.getenv("MONGODB_DB", "Jovian")
MONGO_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017/")

def get_mongo_collection(collection_name):
    client = MongoClient(MONGO_URI)
    db = client[DB_NAME]
    return db[collection_name]

def mongoengine_connect():
    connect(DB_NAME, host=MONGO_URI)
