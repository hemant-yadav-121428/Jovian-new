import logging
import os

os.makedirs("logs", exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler("logs/pipeline.log"),
        logging.StreamHandler()
    ]
)

# Now import the rest
from flask import Flask
from flask_cors import CORS
from config import Config
from models import db, init_app
from routes import auth_bp, info_bp, threat_bp
from routes.pipeline import pipeline_bp

# --- Logging Setup ---
logger = logging.getLogger("jovian_backend")

# --- Flask App and Blueprints ---

app = Flask(__name__)
app.config.from_object(Config)
CORS(app)
init_app(app)

with app.app_context():
    db.create_all()

# Register Blueprints
app.register_blueprint(auth_bp)
app.register_blueprint(info_bp)
app.register_blueprint(threat_bp)
app.register_blueprint(pipeline_bp)

# Error Handlers
@app.errorhandler(404)
def not_found(e):
    logger.warning("404 Not Found: %s", e)
    return {"error": "Not found"}, 404

@app.errorhandler(500)
def server_error(e):
    logger.error("500 Internal Server Error: %s", e)
    return {"error": "Internal server error"}, 500


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5166)
















