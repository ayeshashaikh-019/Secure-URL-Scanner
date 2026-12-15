from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=str(PROJECT_ROOT / ".env"), env_file_encoding="utf-8", extra="ignore")

    app_name: str = "Secure URL Scanner"
    environment: str = "development"
    secret_key: str = "change-this-development-secret-before-deployment"
    access_token_expire_minutes: int = 720
    database_url: str = "postgresql+psycopg2://scanner:scanner_dev_password@localhost:5432/secure_scanner"
    redis_url: str = "redis://localhost:6379/0"
    frontend_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    max_scans_per_hour: int = 20
    scan_timeout_seconds: int = 20
    max_redirects: int = 5
    threat_intel_provider: str = "none"
    virustotal_api_key: str = ""
    admin_email: str = "admin@securescanner.com"
    admin_password: str = "ChangeMe-Admin-2026!"
    retention_days: int = 30

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.frontend_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
