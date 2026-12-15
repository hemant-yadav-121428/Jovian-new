import os
from datetime import date
from dotenv import load_dotenv
import logging
from typing import Optional
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler

load_dotenv()

class ISTFormatter(logging.Formatter):
    def formatTime(self, record, datefmt=None):
        # Convert UTC time to IST (UTC+5:30)
        ist = timezone(timedelta(hours=5, minutes=30))
        ct = datetime.fromtimestamp(record.created, tz=ist)
        if datefmt:
            s = ct.strftime(datefmt)
        else:
            s = ct.strftime("%Y-%m-%d %H:%M:%S %Z")
        return s

class Config:
    """
    A class to handle configuration settings and logging for the application.
    """
    # --- Logging Setup ---
    LOG_DIR = "logs"
    LOG_FILE = os.path.join(LOG_DIR, "pipeline.log")
    os.makedirs(LOG_DIR, exist_ok=True)

    logger: logging.Logger = logging.getLogger("jovian_backend")
    logger.setLevel(logging.DEBUG)
    logger.propagate = False  # Prevent double logging

    if logger.hasHandlers():
        logger.handlers.clear()

    file_handler = RotatingFileHandler(LOG_FILE, maxBytes=5*1024*1024, backupCount=5, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    formatter = ISTFormatter("{asctime} - {levelname} - {message}", style="{")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)  # Set to INFO for production
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    # --- Environment Variables ---
    HTML_OUTPUT_DIR: Optional[str] = os.getenv("HTML_OUTPUT_DIR")
    TEMPLATE_FILE: Optional[str] = os.getenv("TEMPLATE_FILE")
    C4_CONTAINER_PATH: Optional[str] = os.getenv("C4_CONTAINER_PATH")
    STRIDE_PATH: Optional[str] = os.getenv("STRIDE_PATH")
    PLANTUML_JAR_PATH: Optional[str] = os.getenv("PLANTUML_JAR_PATH")
    DIAGRAM_OUTPUT_DIR: Optional[str] = os.getenv("DIAGRAM_OUTPUT_DIR")
    ICON_DIR: Optional[str] = os.getenv("ICON_DIR")
    OLLAMA_SERVICE_URL: Optional[str] = os.getenv("OLLAMA_SERVICE_URL")
    DATABASE_URL: Optional[str] = os.getenv("DATABASE_URL")
    SQLALCHEMY_DATABASE_URI = DATABASE_URL
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    JWT_SECRET = os.getenv("JWT_SECRET")
    JWT_ISSUER = os.getenv("JWT_ISSUER")
    JWT_AUDIENCE = os.getenv("JWT_AUDIENCE")
    DEBUG: bool = os.getenv("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")

    # --- Security limits ---
    CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:4200").split(",") if o.strip()]
    MAX_UPLOAD_BYTES: int = int(os.getenv("MAX_UPLOAD_MB", "200")) * 1024 * 1024
    # Zip archives (uploaded or downloaded repos) are rejected above these limits.
    MAX_EXTRACTED_BYTES: int = int(os.getenv("MAX_EXTRACTED_MB", "1024")) * 1024 * 1024
    MAX_ZIP_ENTRIES: int = int(os.getenv("MAX_ZIP_ENTRIES", "50000"))

    # --- Check for required environment variables ---
    required_vars = {
        'HTML_OUTPUT_DIR': HTML_OUTPUT_DIR,
        'TEMPLATE_FILE': TEMPLATE_FILE,
        'C4_CONTAINER_PATH': C4_CONTAINER_PATH,
        'STRIDE_PATH': STRIDE_PATH,
        'PLANTUML_JAR_PATH': PLANTUML_JAR_PATH,
        'DIAGRAM_OUTPUT_DIR': DIAGRAM_OUTPUT_DIR,
        'ICON_DIR': ICON_DIR,
        'OLLAMA_SERVICE_URL': OLLAMA_SERVICE_URL,
        'DATABASE_URL': DATABASE_URL,
        'JWT_SECRET': JWT_SECRET,
        'JWT_ISSUER': JWT_ISSUER,
        'JWT_AUDIENCE': JWT_AUDIENCE,
    }
    missing_vars = [var for var, value in required_vars.items() if value is None]
    if missing_vars:
        logger.error(f"required variables not found: {', '.join(missing_vars)}")
        raise EnvironmentError(f"required variables not found: {', '.join(missing_vars)}")

    @staticmethod
    def set_output_file(service_name: str) -> None:
        """
        Sets the output file path for the HTML report.
        Args:
            service_name (str): The name of the service for which the report is generated.
        """
        current_date: str = date.today().strftime("%Y-%m-%d")
        os.makedirs(Config.HTML_OUTPUT_DIR, exist_ok=True)
        os.makedirs(Config.DIAGRAM_OUTPUT_DIR, exist_ok=True)
        Config.HTML_OUTPUT_FILE: str = os.path.join(
            Config.HTML_OUTPUT_DIR,
            f"{service_name.replace(' ', '_')}_{current_date}_ThreatModelingReport.html"
        )