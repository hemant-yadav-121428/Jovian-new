"""Application settings, read from environment variables prefixed with ``JOVIAN_``."""
from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="JOVIAN_", extra="ignore")

    env: str = "dev"

    # --- storage ---
    database_url: str = "postgresql+psycopg://jovian:jovian@postgres:5432/jovian"
    redis_url: str = "redis://redis:6379/0"
    # Per-scan subfolders (named by scan id) are created and removed by the runner.
    workspace_dir: str = "/tmp/jovian-workspaces"  # noqa: S108

    # --- auth ---
    jwt_secret: str = Field(min_length=32)
    jwt_issuer: str = "jovian-platform"
    access_token_minutes: int = 15
    refresh_token_days: int = 14
    cookie_secure: bool = False  # set true behind HTTPS
    cors_origins: str = "http://localhost:4200"  # comma-separated

    # --- worker ---
    celery_eager: bool = False  # run tasks inline (tests)
    enable_demo_scanner: bool = True

    # --- AI gateway ---
    ai_base_url: str = "https://openrouter.ai/api/v1"
    ai_api_key: str | None = None
    ai_default_model: str = "openai/gpt-4o-mini"
    ai_max_concurrency: int = 4
    ai_cache_ttl_seconds: int = 7 * 24 * 3600
    ai_timeout_seconds: float = 120.0
    ai_max_retries: int = 3

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
