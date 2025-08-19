import os
from utils.config import Config

class AppConfig:
    UPLOAD_FOLDER = os.getenv("UPLOAD_FOLDER", "uploads")
    REPORT_FOLDER = os.getenv("REPORT_FOLDER", "reports")
    NVD_API_KEY = os.getenv("NVD_API_KEY", "***REMOVED***")
    APP_PORT = int(os.getenv("APP_PORT", 8500))

    os.makedirs(UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(REPORT_FOLDER, exist_ok=True)

    # Path to OWASP Dependency-Check inside Docker container
    DEP_CHECK_PATH = "/opt/dependency-check/bin/dependency-check.sh"

    # Logger from global config
    logger = Config.logger
