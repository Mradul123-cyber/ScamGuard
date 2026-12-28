from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Discord
    discord_token: str = ""

    # Database
    database_url: str = "sqlite+aiosqlite:///./scamguard.db"

    # Detection thresholds (per-guild overrides stored in DB)
    default_confidence_threshold: float = 0.75
    default_auto_delete_threshold: float = 0.85
    default_auto_timeout_threshold: float = 0.95

    # Worker pool
    image_worker_count: int = 5
    image_queue_max_size: int = 500

    # Dashboard
    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = 8080
    dashboard_secret: str = ""

    # Deduplication cache
    hash_cache_max_size: int = 10_000
    phash_similarity_threshold: int = 8  # Hamming distance 0-64; lower = stricter


settings = Settings()
