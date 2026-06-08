"""Backend configuration via pydantic-settings.

Replaces scattered `os.getenv(...)` calls. All knobs live here as a single
typed model and are read once via `get_settings()` (cached).
"""

from __future__ import annotations

import logging
from functools import lru_cache

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_log = logging.getLogger('solen.config')

# Cost floors for the argon2 API-key KDF. Every agent-authenticated request
# runs a verify (even unknown agent ids, via the dummy hash), so the cost
# directly bounds an attacker's asymmetric-memory-DoS leverage on those
# routes. We refuse to start with a *too-weak* configuration, but the test
# suite deliberately lowers the work factor for speed — so the floor is only
# enforced when `SOLEN_ENFORCE_HASH_FLOORS` is set (production / staging).
MIN_HASH_TIME_COST = 2
MIN_HASH_MEMORY_COST = 32 * 1024  # 32 MB
MIN_HASH_PARALLELISM = 1

# Known severities, mirrored from the webhook severity ladder. Declared here so
# config can fail fast on a typo'd `SOLEN_WEBHOOK_MIN_SEVERITY` rather than the
# webhook service silently flooring an unknown value to 'high'.
_KNOWN_SEVERITIES = {'info', 'low', 'medium', 'high', 'critical'}

# Minimum acceptable length for a seedable default org token. A short/empty
# token on the self-provisioning enroll path is a trivially guessable
# org-takeover primitive, so we refuse to seed from one.
MIN_DEFAULT_ORG_TOKEN_LEN = 24


class BackendSettings(BaseSettings):
    """Solen backend configuration.

    Values resolve from (highest to lowest precedence): env vars → `.env`
    file (if present in the cwd) → defaults declared here.
    """

    model_config = SettingsConfigDict(
        env_prefix='SOLEN_',
        env_file='.env',
        env_file_encoding='utf-8',
        case_sensitive=False,
        extra='ignore',
    )

    # Database
    database_url: str = Field(
        default='postgresql+psycopg2://solen:solen@db:5432/solen',
        validation_alias='DATABASE_URL',
    )

    # Default org for first-run / dev (so the agent can enroll without a real
    # org-management UI). Production deployments leave these unset and provision
    # orgs explicitly.
    default_org_token: str | None = Field(
        default=None,
        validation_alias='SOLEN_DEFAULT_ORG_TOKEN',
    )
    default_org_name: str = Field(
        default='Default Org',
        validation_alias='SOLEN_DEFAULT_ORG_NAME',
    )

    # Server-side pepper (HMAC key) for hashing org tokens at rest. Set this
    # to a long random secret in production; when unset, org tokens are still
    # hashed (SHA-256) but without the pepper's leaked-DB protection.
    org_token_pepper: str | None = Field(
        default=None,
        validation_alias='SOLEN_ORG_TOKEN_PEPPER',
    )

    # Whether to enforce the argon2 cost floors at startup. Off by default so
    # the test suite's deliberately-weak fast config still boots; production
    # deployments set `SOLEN_ENFORCE_HASH_FLOORS=1`.
    enforce_hash_floors: bool = Field(
        default=False,
        validation_alias='SOLEN_ENFORCE_HASH_FLOORS',
    )

    # Service
    service_name: str = 'solen-backend'

    # Hashing — exposed for tests that need a deterministic / fast configuration.
    api_key_hash_time_cost: int = 2
    api_key_hash_memory_cost: int = 64 * 1024  # 64 MB
    api_key_hash_parallelism: int = 2

    # Outbound webhook for high-severity alert notifications. The
    # backend POSTs an HMAC-signed JSON payload per qualifying alert to
    # the configured URL; leave the URL empty to disable the integration.
    webhook_url: str | None = Field(default=None, validation_alias='SOLEN_WEBHOOK_URL')
    webhook_secret: str | None = Field(default=None, validation_alias='SOLEN_WEBHOOK_SECRET')
    webhook_min_severity: str = Field(default='high', validation_alias='SOLEN_WEBHOOK_MIN_SEVERITY')
    webhook_timeout_secs: float = Field(default=5.0, validation_alias='SOLEN_WEBHOOK_TIMEOUT_SECS')
    # `solen` (default) sends a flat JSON object matching the alert
    # schema. `slack` wraps the payload in Slack's `text` + `blocks`
    # format so an Incoming Webhook URL works without an intermediate
    # relay. Slack mode bypasses the HMAC signature (Slack ignores it).
    webhook_format: str = Field(default='solen', validation_alias='SOLEN_WEBHOOK_FORMAT')

    # Background retention scheduler interval. The scheduler walks every
    # org with `alert_retention_days` set and prunes anything older
    # than that. Default 1h is fine for the per-day TTLs operators
    # typically configure; set to `0` to disable the loop entirely.
    retention_interval_secs: float = Field(
        default=3600.0,
        validation_alias='SOLEN_RETENTION_INTERVAL_SECS',
    )

    # Comma-separated list of origins allowed to call the API from a
    # browser via CORS. The SPA in `apps/web` uses this in dev (Vite
    # serves on `http://127.0.0.1:5173`); production deployments serve
    # the SPA from the same origin and can leave this empty. `*`
    # allows any origin and disables credential mode — only use it for
    # local experimentation.
    cors_allow_origins: str = Field(
        default='http://127.0.0.1:5173,http://localhost:5173',
        validation_alias='SOLEN_CORS_ALLOW_ORIGINS',
    )

    # Comma-separated CIDR allowlist of trusted reverse-proxy peers. Only when
    # the immediate TCP peer is inside one of these ranges does the rate
    # limiter honor `X-Forwarded-For` (taking the right-most untrusted hop).
    # Unset → never trust XFF (the immediate peer is used), which is safe but
    # buckets every client behind a proxy under one shared key.
    trusted_proxy_cidrs: str = Field(
        default='',
        validation_alias='SOLEN_TRUSTED_PROXY_CIDRS',
    )

    @field_validator('webhook_min_severity')
    @classmethod
    def _check_webhook_min_severity(cls, v: str) -> str:
        val = (v or '').strip().lower()
        if val not in _KNOWN_SEVERITIES:
            raise ValueError(
                f'SOLEN_WEBHOOK_MIN_SEVERITY must be one of {sorted(_KNOWN_SEVERITIES)}, '
                f'got {v!r}'
            )
        return val

    @model_validator(mode='after')
    def _enforce_hash_floors(self) -> 'BackendSettings':
        if self.enforce_hash_floors:
            problems = []
            if self.api_key_hash_time_cost < MIN_HASH_TIME_COST:
                problems.append(f'time_cost {self.api_key_hash_time_cost} < {MIN_HASH_TIME_COST}')
            if self.api_key_hash_memory_cost < MIN_HASH_MEMORY_COST:
                problems.append(
                    f'memory_cost {self.api_key_hash_memory_cost} < {MIN_HASH_MEMORY_COST}'
                )
            if self.api_key_hash_parallelism < MIN_HASH_PARALLELISM:
                problems.append(
                    f'parallelism {self.api_key_hash_parallelism} < {MIN_HASH_PARALLELISM}'
                )
            if problems:
                raise ValueError(
                    'argon2 cost params below the security floor: ' + ', '.join(problems)
                )
        return self


def validate_default_org_token_for_seeding(cfg: 'BackendSettings') -> None:
    """Refuse a weak/empty default org token when self-provision seeding is on.

    The unauthenticated `/v1/agents/enroll` path can self-provision the
    default org from `SOLEN_DEFAULT_ORG_TOKEN`. A short or empty token there
    is an org-takeover primitive, so we fail loudly. Called from app startup
    (so tests that never seed aren't affected) — see `main.py` lifespan.
    """
    tok = cfg.default_org_token
    if not tok:
        return  # seeding disabled — nothing to validate
    if len(tok) < MIN_DEFAULT_ORG_TOKEN_LEN:
        raise RuntimeError(
            'SOLEN_DEFAULT_ORG_TOKEN is too short for the self-provisioning enroll '
            f'path (got {len(tok)} chars, need >= {MIN_DEFAULT_ORG_TOKEN_LEN}). '
            'Set a long random token or unset it and provision orgs explicitly.'
        )


@lru_cache(maxsize=1)
def get_settings() -> BackendSettings:
    """Cached accessor. Tests can clear the cache via `get_settings.cache_clear()`."""
    return BackendSettings()
