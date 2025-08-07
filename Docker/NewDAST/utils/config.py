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