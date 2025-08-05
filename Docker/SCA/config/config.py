import os
from typing import List
from pydantic import BaseSettings, Field

class Settings(BaseSettings):
    # MongoDB
    MONGO_URI: str = Field("mongodb://localhost:27017", env="MONGO_URI")
    DATABASE_NAME: str = Field("scanner", env="DATABASE_NAME")

    # Storage
    UPLOAD_FOLDER: str = Field("uploads", env="UPLOAD_FOLDER")
    REPORT_FOLDER: str = Field("reports", env="REPORT_FOLDER")
    MAX_FILE_SIZE: int = Field(50 * 1024 * 1024, env="MAX_FILE_SIZE")  # 50MB
    ALLOWED_EXTENSIONS: List[str] = Field(
        ['.jar', '.war', '.zip', '.tar', '.gz', '.json', '.xml', '.yml', '.yaml', '.pom'],
        env="ALLOWED_EXTENSIONS"
    )

    # Dependency-check / Docker
    DOCKER_IMAGE: str = Field("owasp/dependency-check:8.4.0", env="DOCKER_IMAGE")
    SCAN_TIMEOUT: int = Field(300, env="SCAN_TIMEOUT")  # seconds

    # App & security
    LOG_LEVEL: str = Field("INFO", env="LOG_LEVEL")
    TRUSTED_HOSTS: List[str] = Field(["*"], env="TRUSTED_HOSTS")
    SECRET_KEY: str = Field("change-this-in-production", env="SECRET_KEY")

    class Config:
        env_file = ".env"
        case_sensitive = False

settings = Settings()
