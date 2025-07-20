import os
from flask import Flask
from flask_cors import CORS
from utils.config import Config
from mongomodels import * 
from routes import auth_bp, info_bp, threat_bp, sast_bp
from routes.pipeline import pipeline_bp
from utils.mongo import mongoengine_connect

os.makedirs("logs", exist_ok=True)

# --- Flask App and Blueprints ---
app = Flask(__name__)
app.config.from_object(Config)
CORS(app)

mongoengine_connect()

# Register Blueprints
app.register_blueprint(auth_bp)
app.register_blueprint(info_bp)
app.register_blueprint(threat_bp)
app.register_blueprint(pipeline_bp)
app.register_blueprint(sast_bp)

# Error Handlers
@app.errorhandler(404)
def not_found(e):
    Config.logger.warning("404 Not Found: %s", e)
    return {"error": "Not found"}, 404

@app.errorhandler(500)
def server_error(e):
    Config.logger.error("500 Internal Server Error: %s", e)
    return {"error": "Internal server error"}, 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5166)
















