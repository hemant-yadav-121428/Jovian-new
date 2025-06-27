from pymongo import MongoClient
import json

# Connect to MongoDB (adjust URI as needed)
client = MongoClient("mongodb://localhost:27017/")
db = client["temp"]
collection = db["vulnerability_reports"]

# Load your JSON file
with open("D:\\jovian 2\\Jovian Project\\SeCoRA-main\\src\\vulnerability_report11.json", "r") as f:
    report_json = json.load(f)

# Set your custom id (for example, use the file_name or a UUID)
doc_id = "report_json.id"  # e.g., report_json.get("file_name") or a uuid string

# Prepare the document
document = {
    "id": doc_id,
    "content": report_json
}

# Insert into MongoDB
result = collection.insert_one(document)
print("Inserted document ID:", result.inserted_id)