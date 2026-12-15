import os

from flask import Flask, jsonify
from flask_cors import CORS
from werkzeug.exceptions import RequestEntityTooLarge

from models import *  # noqa: F401,F403  (registers MongoEngine documents)
from routes import auth_bp, info_bp, sast_bp, threat_bp
from routes.pipeline import pipeline_bp
from routes.scanners import scanners_bp
from utils.config import Config
from utils.mongo import mongoengine_connect

os.makedirs("logs", exist_ok=True)

app = Flask(__name__)
app.config.from_object(Config)
app.config["MAX_CONTENT_LENGTH"] = Config.MAX_UPLOAD_BYTES

# Only the frontend origin(s) may call the API from a browser.
CORS(app, origins=Config.CORS_ORIGINS)

mongoengine_connect()

app.register_blueprint(auth_bp)
app.register_blueprint(info_bp)
app.register_blueprint(threat_bp)
app.register_blueprint(pipeline_bp)
app.register_blueprint(sast_bp)
app.register_blueprint(scanners_bp)


@app.get("/api/health")
def health():
    return {"status": "ok"}, 200


@app.errorhandler(RequestEntityTooLarge)
def too_large(e):
    limit_mb = Config.MAX_UPLOAD_BYTES // (1024 * 1024)
    return jsonify({"error": f"Upload too large (limit {limit_mb} MB)"}), 413


@app.errorhandler(404)
def not_found(e):
    Config.logger.warning("404 Not Found: %s", e)
    return {"error": "Not found"}, 404


@app.errorhandler(500)
def server_error(e):
    Config.logger.error("500 Internal Server Error: %s", e)
    return {"error": "Internal server error"}, 500


if __name__ == "__main__":
    app.run(debug=Config.DEBUG, host="0.0.0.0", port=5166)
