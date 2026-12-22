"""Runtime settings. Secrets come from the environment / .env only."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Defaults are HOST-side; docker-compose overrides them per service."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Stream
    redpanda_bootstrap: str = "localhost:19092"
    alerts_topic: str = "alerts.raw"
    consumer_group: str = "triage-ingest"

    # Alert store
    opensearch_url: str = "http://localhost:9200"
    opensearch_alerts_index: str = "alerts"

    # Cache (milestone 2)
    redis_url: str = "redis://localhost:6379/0"

    # Threat intel (milestone 2).
    # Default mode is "fixture": no keys, no network, deterministic demo.
    intel_mode: str = "fixture"
    intel_fixture_root: str = "fixtures/intel"
    intel_cache_enabled: bool = True
    intel_cache_ttl_seconds: int = 24 * 60 * 60
    intel_timeout_seconds: float = 5.0
    intel_retries: int = 1
    intel_breaker_threshold: int = 3
    intel_breaker_recovery_s: float = 30.0
    #: plan.md section 6.1 also wants a cache fallback on timeout; the
    #: milestone brief specifies it for 429 only. See DECISIONS D15.
    intel_stale_on_timeout: bool = False

    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    misp_url: str = ""
    misp_api_key: str = ""
    attack_stix_path: str = "data/attack/enterprise-attack.json"

    # Correlation (milestone 3). Deterministic code, no LLM involved.
    correlate_consumer_group: str = "triage-correlate"
    #: Largest gap between two consecutive alerts sharing an entity that still
    #: links them. Chained, so a long campaign stays one incident.
    correlate_window_seconds: int = 30 * 60
    #: Distinct alerts an entity may appear in before it stops linking. Guards
    #: against hubs - gateways, monitoring accounts - merging the world.
    correlate_degree_cap: int = 25
    #: Comma-separated entity keys, e.g. "ip:10.0.0.1,user:svc_backup".
    correlate_deny_extra: str = ""
    #: Comma-separated keys that link even past the degree cap.
    correlate_allow: str = ""

    # AI gateway - the ONLY way the app reaches a model (milestone 4)
    litellm_base_url: str = "http://localhost:4000"
    litellm_master_key: str = ""
    triage_model: str = "triage-primary"
    triage_model_fallback: str = "triage-fallback"

    # Observability
    langfuse_host: str = "http://localhost:3000"
    langfuse_public_key: str = ""
    langfuse_secret_key: str = ""

    # Audit store (milestone 5)
    database_url: str = "postgresql+psycopg://triage:triage-local-dev@localhost:5432/triage"
    minio_endpoint: str = "http://localhost:9000"
    minio_root_user: str = "minioadmin"
    minio_root_password: str = ""
    audit_bucket: str = "triage-audit"

    # Behaviour
    response_dry_run: bool = True
    log_level: str = "INFO"
    ingest_batch_size: int = 50
    ingest_batch_timeout_ms: int = 1000


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
