import os
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[3]  # D:\Desktop\Intelligent-NIDS-Platform


class Settings(BaseSettings):
    PROJECT_NAME: str = "Intelligent Network Intrusion Detection & Security Monitoring Platform"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"

    SECRET_KEY: str = "nids-super-secret-key-change-in-production-32bytesmin"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'backend' / 'nids_platform.db').as_posix()}"

    SURICATA_EVE_PATH: str = str(BASE_DIR / "data" / "sample" / "eve.json")
    ZEEK_LOG_DIR: str = str(BASE_DIR / "data" / "sample" / "zeek")
    ZEEK_ENABLED_LOGS: str = "conn,dns,http,ssl,notice,weird"

    ML_MODEL_DIR: str = str(BASE_DIR / "ml" / "models")
    REPORTS_DIR: str = str(BASE_DIR / "data" / "reports")
    IMPORTS_DIR: str = str(BASE_DIR / "data" / "imports")

    DEMO_MODE: bool = True
    ENABLE_ML_DETECTION: bool = True
    CORRELATION_WINDOW_SECONDS: int = 60
    RETENTION_DAYS: int = 30

    model_config = SettingsConfigDict(env_file=str(BASE_DIR / ".env"), extra="allow")


settings = Settings()
