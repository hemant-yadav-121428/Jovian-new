"""Application settings, read from environment variables prefixed with ``JOVIAN_``."""
from functools import lru_cache
from pathlib import Path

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

    # --- scan sources (repo clone / ZIP upload) ---
    upload_dir: str = "/data/uploads"
    max_upload_mb: int = 200
    max_extracted_mb: int = 1024
    max_zip_entries: int = 50_000
    max_repo_mb: int = 1024
    clone_timeout_seconds: int = 300
    # Dev only: allow cloning from private/loopback addresses (e.g. a local Gitea).
    allow_private_source_hosts: bool = False
    source_token_ttl_seconds: int = 2 * 3600

    # --- SCA (Trivy) ---
    trivy_path: str = "trivy"
    trivy_cache_dir: str = "/data/trivy-cache"
    trivy_timeout_seconds: int = 900

    # --- SAST (OpenGrep + gitleaks) ---
    opengrep_path: str = "opengrep"
    gitleaks_path: str = "gitleaks"
    sast_rules_dir: str = "/opt/sast-rules"
    # Jovian's own rules (ours to license; tested with `opengrep test`): run alongside the vendored set.
    sast_own_rules_dir: str = str(Path(__file__).parent / "scanners" / "rules")
    sast_timeout_seconds: int = 1800
    sast_rule_timeout_seconds: int = 30
    sast_max_target_kb: int = 1000
    sast_ai_triage: bool = True  # only runs when an AI key is configured
    sast_ai_max_findings: int = 50  # most severe first; bounds cost per scan

    # --- DAST (ZAP + nuclei) ---
    zap_url: str = "http://zap:8090"
    zap_api_key: str | None = None
    nuclei_path: str = "nuclei"
    nuclei_templates_dir: str = "/opt/nuclei-templates"
    dast_max_minutes: int = 60  # hard cap per scan; config.max_minutes can only lower it
    dast_default_minutes: int = 20
    dast_rate_limit: int = 50  # max requests/second from nuclei
    dast_verification_valid_days: int = 90
    # Dev/lab only: hosts that may be scanned without ownership verification (e.g. a local
    # OWASP Juice Shop). Comma-separated host names. Never set this in production.
    dast_lab_hosts: str = ""

    # --- threat intel enrichment (EPSS, CISA KEV) ---
    enable_intel: bool = True
    # Look dependencies up on osv.dev (malicious packages, new advisories). This sends every package name and
    # version, private package names included, to that service. Turn off if that isn't acceptable.
    enable_osv: bool = True
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    kev_feed_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    intel_cache_seconds: int = 24 * 3600

    # --- login rate limiting ---
    login_max_failures_per_email: int = 10
    login_max_failures_per_ip: int = 50
    login_failure_window_seconds: int = 15 * 60

    # --- AI gateway ---
    ai_base_url: str = "https://openrouter.ai/api/v1"
    ai_api_key: str | None = None
    ai_default_model: str = "openai/gpt-4o-mini"
    # Thinking models (e.g. Gemini 3.x) spend tokens reasoning before answering; "low" keeps them fast and
    # leaves room for the answer. Sent only when set (not every provider accepts it).
    ai_reasoning_effort: str | None = None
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
