"""Agent runtime configuration.

Loads configuration from (in order of precedence):
1. Environment variables (`SOLEN_*`)
2. `~/.solen/config.json`
3. Hard-coded defaults

Implementation backed by pydantic-settings; the public surface is
`load_config()` returning a plain dict (the legacy callers expect
`cfg.get('interval', 600)` style access).
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict
from pydantic_settings.sources import EnvSettingsSource
from pydantic_settings.sources.providers.env import parse_env_vars

from .paths import solen_home

# Snapshot of the sanitized environment for the in-progress load_config().
# The custom env source below reads from this (a COPY of os.environ with
# unparseable guarded ints removed) instead of the live process environment,
# so load_config never mutates os.environ and a concurrent reader can't see a
# var transiently missing (Finding: env mutation race).
_sanitized_env: Mapping[str, str] | None = None


def _read_file_config() -> dict[str, Any]:
    path = os.path.join(solen_home(), 'config.json')
    if not os.path.isfile(path):
        return {}
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data


# Some env vars don't follow the SOLEN_<FIELD> pattern; map those explicitly.
# Without these aliases, e.g. `pinned_model_sha256` would expect SOLEN_PINNED_MODEL_SHA256
# but the documented env is SOLEN_MODEL_PIN_SHA256.
_ENV_ALIASES = {
    'pinned_model_sha256': 'SOLEN_MODEL_PIN_SHA256',
    'metrics_http_enabled': 'SOLEN_METRICS_HTTP',
    # Legacy short name kept as an alias so users who already set
    # SOLEN_METRICS_PORT (instead of SOLEN_METRICS_HTTP_PORT) keep working.
    'metrics_http_port': 'SOLEN_METRICS_PORT',
    'drift_z_threshold': 'SOLEN_DRIFT_Z',
    'alert_webhook_url': 'SOLEN_ALERT_WEBHOOK',
}


class _SnapshotEnvSource(EnvSettingsSource):
    """Env settings source that reads the sanitized snapshot in
    `_sanitized_env` instead of the live `os.environ`.

    Falls back to `os.environ` when no snapshot is active (e.g. a direct
    `AgentSettings()` outside `load_config`), so behaviour is unchanged
    there.
    """

    def _load_env_vars(self) -> Mapping[str, str | None]:
        if _sanitized_env is not None:
            # Normalize the snapshot exactly as the default source normalizes
            # os.environ (case-folding when case_sensitive is False, empty
            # handling, none-str parsing) so field lookup matches.
            return parse_env_vars(
                _sanitized_env,
                self.case_sensitive,
                self.env_ignore_empty,
                self.env_parse_none_str,
            )
        return super()._load_env_vars()


class AgentSettings(BaseSettings):
    """Pydantic model describing every Solen agent configuration knob."""

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Replace the default env source with one that honors the sanitized
        # snapshot, preserving the normal source precedence otherwise.
        return (
            init_settings,
            _SnapshotEnvSource(settings_cls),
            dotenv_settings,
            file_secret_settings,
        )

    model_config = SettingsConfigDict(
        env_prefix='SOLEN_',
        case_sensitive=False,
        extra='ignore',
        # Pydantic v2: 'model_' prefix is reserved unless we opt out.
        protected_namespaces=(),
        # Allow the merged config.json dict (keyed by FIELD NAME) passed to
        # AgentSettings.model_validate() in load_config() to populate fields
        # that only declare a validation_alias (the _ENV_ALIASES set). Without
        # this, file values for pinned_model_sha256 / metrics_http_enabled /
        # metrics_http_port / drift_z_threshold / alert_webhook_url are
        # silently dropped — the model only accepts them under their SOLEN_*
        # alias. The env-var path is unaffected: the alias still resolves env
        # vars, and the unprefixed bare field name is NOT a registered env
        # source, so it stays inert for env loading.
        populate_by_name=True,
    )

    # Model auto-update
    model_url: str | None = None
    model_sha256: str | None = None
    # Aliases below intentionally list ONLY the fully-qualified SOLEN_* env name
    # — including the bare lowercase field name would let unprefixed env vars
    # (e.g. `pinned_model_sha256=...`) override security-sensitive settings.
    pinned_model_sha256: str | None = Field(
        default=None,
        validation_alias=AliasChoices(_ENV_ALIASES['pinned_model_sha256']),
    )

    # Loop
    interval: int = 600
    no_update: bool = False

    # Telemetry
    telemetry_enabled: bool = False
    telemetry_exporter: Literal['file', 'http', 'syslog', 'backend'] = 'file'
    telemetry_endpoint: str | None = None
    telemetry_batch_size: int = 50
    telemetry_flush_secs: int = 5
    telemetry_redact: str = ''
    # When enabled, the in-memory queue is mirrored to a SQLite file on
    # `~/.solen/state/queue.db` so events survive crashes and offline
    # periods. The worker drains disk → memory at each flush cycle.
    telemetry_disk_queue_enabled: bool = False
    # Hard cap on the durable queue. Old records are evicted once we
    # exceed this so a long offline period can't run the agent out of
    # disk. 50_000 ≈ a few weeks of normal-volume telemetry.
    telemetry_disk_queue_max: int = 50000

    # Metrics
    metrics_enabled: bool = False
    metrics_http_enabled: bool = Field(
        default=True,
        validation_alias=AliasChoices(_ENV_ALIASES['metrics_http_enabled']),
    )
    metrics_http_port: int = Field(
        default=9464,
        # Accept either the prefix-derived SOLEN_METRICS_HTTP_PORT or the
        # legacy SOLEN_METRICS_PORT.
        validation_alias=AliasChoices('SOLEN_METRICS_HTTP_PORT', _ENV_ALIASES['metrics_http_port']),
    )
    # Bind address for the metrics HTTP exporter. Loopback by default so the
    # endpoint isn't exposed to the network; an operator can deliberately widen
    # it via SOLEN_METRICS_HTTP_ADDR or the config.json `metrics_http_addr` key.
    # Read by loop.py / MetricsServer. Without this field the documented knob
    # was inert (load_config's field-keyed merge dropped it) and the bind was
    # always 127.0.0.1.
    metrics_http_addr: str = Field(
        default='127.0.0.1',
        validation_alias=AliasChoices('SOLEN_METRICS_HTTP_ADDR'),
    )
    metrics_sample_secs: int = 5

    # Event-driven collection (between-tick sampler). When enabled, a
    # background thread polls the process/connection tables faster than the
    # tick interval and feeds an event-window summary into each inference tick.
    # Degrades cleanly to today's polling behaviour when disabled.
    events_enabled: bool = False
    events_sample_secs: int = 5
    # Which event-source tier to use when events are enabled:
    #   'auto'    — prefer the privileged kernel source, fall back to the sampler
    #   'kernel'  — demand the real Linux netlink-connector source (logs and
    #               falls back to the sampler if it can't bind / no CAP_NET_ADMIN)
    #   'sampler' — force the unprivileged between-tick sampler
    events_source: Literal['auto', 'kernel', 'sampler'] = 'auto'

    # Userspace tamper-detection watchdog. A daemon thread periodically
    # re-hashes the active/bundled model, checks state-dir permissions, and
    # notes process-identity changes, emitting `tamper_*` telemetry. It
    # DETECTS, it does not PREVENT (real tamper-proofing needs a protected
    # service / signed driver). Default-on; cheap and best-effort.
    watchdog_enabled: bool = True

    # Drift
    drift_enabled: bool = False
    drift_window: int = 200
    drift_z_threshold: float = Field(
        default=4.0,
        validation_alias=AliasChoices(_ENV_ALIASES['drift_z_threshold']),
    )

    # EDR detection engines (separate detectors, not model features). Each
    # runs per tick and emits findings as their own alert events. Default-on
    # so a fresh deployment gets real detections; the memory scanner and IOC
    # matcher are no-ops where they have nothing to inspect.
    ioa_enabled: bool = True
    memscan_enabled: bool = True
    ioc_enabled: bool = True

    # Real synchronous exec prevention (Linux fanotify FAN_OPEN_EXEC_PERM).
    # HIGH-RISK and OPT-IN: when enabled the agent answers the kernel's
    # pre-execve permission event and DENYs execution of blocklisted paths +
    # IOC-feed sha256 hashes before the binary runs. Fails open and degrades
    # to detection-only without fanotify / CAP_SYS_ADMIN. Default OFF.
    #   SOLEN_PREVENTION_ENABLED — turn enforcement on (default off)
    #   SOLEN_PREVENTION_PATHS   — comma-separated exec path prefixes to block
    #   SOLEN_PREVENTION_MARKS   — comma-separated mounts to watch (default '/')
    prevention_enabled: bool = False
    prevention_paths: str | None = None
    prevention_marks: str | None = None
    # Fail-CLOSED mode for oversized/unhashable execs while an enforce blocklist
    # is active: when True, the guard DENYs an exec it can't hash instead of
    # failing open. HIGH-RISK (can block legitimate large binaries), so OFF by
    # default. Read by runtime/loop.py to arm FanotifyExecGuard(deny_unhashable=).
    #   SOLEN_PREVENTION_DENY_UNHASHABLE — arm fail-closed on unhashable exec
    prevention_deny_unhashable: bool = False

    # Alerts
    alert_webhook_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices(_ENV_ALIASES['alert_webhook_url']),
    )

    @field_validator('interval')
    @classmethod
    def _interval_min(cls, v: int) -> int:
        return max(30, int(v))

    @field_validator(
        'telemetry_batch_size',
        'telemetry_flush_secs',
        'telemetry_disk_queue_max',
        'metrics_sample_secs',
        'events_sample_secs',
    )
    @classmethod
    def _positive_int(cls, v: int) -> int:
        return max(1, int(v))

    @field_validator('drift_window')
    @classmethod
    def _drift_window_min(cls, v: int) -> int:
        return max(10, int(v))


def _env_aliases_for_field(field_name: str) -> set[str]:
    """Return every environment-variable name that can populate `field_name`.

    A field may accept multiple env names (e.g. metrics_http_port accepts both
    the prefix-derived SOLEN_METRICS_HTTP_PORT and the legacy SOLEN_METRICS_PORT
    via AliasChoices). The env-over-file precedence guard in load_config must
    consider ALL of them — otherwise setting the field via one accepted alias
    while only the OTHER name is checked lets the config-file value wrongly win
    (Finding: env-over-file broken for multi-alias fields).

    Names come from the field's validation_alias (AliasChoices / plain str) plus
    the prefix-derived SOLEN_<FIELD> default. Only SOLEN_-prefixed names are
    treated as env names — a bare lowercase field name is intentionally NOT a
    registered env source (see the AgentSettings alias notes).
    """
    names: set[str] = set()
    field = AgentSettings.model_fields.get(field_name)
    if field is not None:
        alias = field.validation_alias
        if isinstance(alias, AliasChoices):
            for choice in alias.choices:
                if isinstance(choice, str):
                    names.add(choice)
        elif isinstance(alias, str):
            names.add(alias)
    # The prefix-derived default env name is always an accepted source unless a
    # validation_alias overrides it; include it so single-alias and unaliased
    # fields keep working. (Matches the SOLEN_ env_prefix on AgentSettings.)
    if not names:
        names.add(f'SOLEN_{field_name.upper()}')
    return {n for n in names if n.startswith('SOLEN_')}


def _coerce_int_with_fallback(value: Any, fallback: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


_INT_FIELDS_TO_GUARD = {
    'SOLEN_INTERVAL',
    'SOLEN_TELEMETRY_BATCH_SIZE',
    'SOLEN_TELEMETRY_FLUSH_SECS',
    'SOLEN_METRICS_PORT',
    'SOLEN_METRICS_SAMPLE_SECS',
    'SOLEN_EVENTS_SAMPLE_SECS',
    'SOLEN_DRIFT_WINDOW',
}


def _sanitized_environ() -> dict[str, str]:
    """Return a COPY of os.environ with unparseable guarded ints removed.

    Historical behavior is "silently keep the file value (or default) when the
    env var is malformed". pydantic-settings would otherwise raise
    ValidationError and crash the agent at startup. Building a sanitized copy
    (rather than deleting from the live os.environ and restoring it) means
    load_config never mutates the process environment, so a concurrent reader
    can never observe a var transiently missing.
    """
    env = dict(os.environ)
    for key in _INT_FIELDS_TO_GUARD:
        raw = env.get(key)
        if raw is None:
            continue
        try:
            int(raw)
        except ValueError:
            del env[key]
    return env


def load_config() -> dict[str, Any]:
    """Load merged configuration. Env vars override file values; file overrides defaults.

    Returns a plain dict so existing call sites (`cfg.get('interval', 600)`) keep
    working unchanged.
    """
    global _sanitized_env
    file_cfg = _read_file_config()
    sanitized = _sanitized_environ()

    # try/finally so the module-level snapshot is always cleared, even if
    # pydantic raises a ValidationError mid-load (e.g. a bad
    # `SOLEN_TELEMETRY_EXPORTER=foo` that fails Literal validation). We never
    # touch the live os.environ, so there is nothing to "restore" and no
    # window where a concurrent reader sees a var missing.
    _sanitized_env = sanitized
    try:
        # Phase 1: build defaults from the (sanitized) environment. We can't
        # pass the file dict straight to AgentSettings because env vars must
        # take precedence; pydantic-settings treats explicit init args as the
        # highest-priority source. Instead, we construct settings from
        # env-only first, then override with file values for any field whose
        # env var is NOT set.
        env_only_settings = AgentSettings()

        merged: dict[str, Any] = env_only_settings.model_dump()
        for key, file_value in file_cfg.items():
            if key not in merged:
                continue  # ignore unknown keys silently
            # Env wins if ANY accepted env alias for this field is set — a field
            # may accept multiple names (e.g. SOLEN_METRICS_HTTP_PORT and the
            # legacy SOLEN_METRICS_PORT), and checking only one would let the
            # file override an env value set via the other.
            if any(name in sanitized for name in _env_aliases_for_field(key)):
                continue  # env wins
            merged[key] = file_value

        # Re-apply validators on the merged dict so file values are clamped/coerced
        # the same way env values are.
        final = AgentSettings.model_validate(merged).model_dump()
    finally:
        _sanitized_env = None

    return final
