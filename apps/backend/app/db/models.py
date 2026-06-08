"""SQLAlchemy declarative models for the Solen backend.

The schema is intentionally narrow — orgs (tenants), agents (endpoints),
policies (versioned rule bundles assigned to orgs), and alerts (events
ingested from agents). New tables get their own Alembic migration in
`apps/backend/migrations/versions/`.
"""

from __future__ import annotations

import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import declarative_base, relationship

from ..core.time import utcnow_naive as _utcnow_naive

# DB-side default mirroring the Python `_utcnow_naive` ORM default, set on
# every NOT NULL timestamp column by migration 0019 (and 0025 for
# `alert_saved_views.created_at`). Declaring it on the ORM column keeps the
# ORM-built SQLite test schema and the migration-built Postgres schema in
# agreement at the default level (and autogenerate quiet). naive-UTC, not a
# bare `now()`, to avoid session-tz drift on a non-UTC server.
_UTCNOW_SERVER_DEFAULT = text("timezone('utc', now())")

# Use Postgres `JSONB` (indexable, binary) in production but fall back to
# generic `JSON` (text-encoded) on SQLite so the test suite stays
# zero-dependency. Same Python type at the ORM layer either way.
JSONType = JSON().with_variant(JSONB(), 'postgresql')

Base = declarative_base()


class Organization(Base):
    __tablename__ = 'organizations'

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(200), nullable=False)
    # `org_token` is retained nullable for backward compatibility, but auth no
    # longer reads it — lookups go through `org_token_hash` (keyed HMAC-SHA256
    # of the token, so a leaked DB can't recover or replay tokens). New rows
    # leave it NULL; the plaintext is returned to the operator exactly once at
    # create/rotate time and never re-read.
    org_token = Column(String(128), unique=True, nullable=True, index=True)
    org_token_hash = Column(String(64), unique=True, nullable=True, index=True)
    # Rotation grace: the previous token continues to authenticate for a
    # short window after rotation so an in-flight script doesn't wedge.
    prev_org_token = Column(String(128), nullable=True, index=True)
    prev_org_token_hash = Column(String(64), nullable=True, index=True)
    prev_org_token_expires_at = Column(DateTime, nullable=True)
    # Days of alert history this org wants kept. `None` opts the org
    # out of the background retention scheduler — same as before the
    # feature shipped. Operators set this from the admin API.
    alert_retention_days = Column(Integer, nullable=True)
    # Quiet-hours window for outbound webhook delivery (UTC, 0..23).
    # While `now` is inside the window, only `critical` severity
    # webhooks fire. Both `None` disables the gate. A window that
    # wraps midnight is expressed with `start > end`.
    webhook_quiet_hours_start = Column(Integer, nullable=True)
    webhook_quiet_hours_end = Column(Integer, nullable=True)
    # Override for the fingerprint coalesce window in seconds. `None`
    # uses the global default (`FINGERPRINT_COALESCE_WINDOW`). Bounds
    # are enforced at the schema layer (60s..30d) so a runaway value
    # can't turn coalescing into "never group" or "group forever".
    coalesce_window_secs = Column(Integer, nullable=True)
    created_at = Column(
        DateTime, default=_utcnow_naive, nullable=False, server_default=_UTCNOW_SERVER_DEFAULT
    )

    agents = relationship('Agent', back_populates='organization')
    policies = relationship('Policy', back_populates='organization')
    alerts = relationship('Alert', back_populates='organization')


class Agent(Base):
    __tablename__ = 'agents'

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    hostname = Column(String(255), nullable=False)
    os = Column(String(100), nullable=True)
    api_key_hash = Column(String(255), nullable=False)
    policy_version = Column(String(64), nullable=True)
    created_at = Column(
        DateTime, default=_utcnow_naive, nullable=False, server_default=_UTCNOW_SERVER_DEFAULT
    )
    last_seen_at = Column(DateTime, nullable=True)
    # Free-form operator tags. List of short strings used to group fleet
    # subsets (e.g. `prod`, `lab`, `eu-west`). Stored as JSON to avoid an
    # extra join table while the cardinality stays small.
    tags = Column(JSONType, nullable=False, default=list)
    # Set when an operator decommissions the agent. Decommissioned agents
    # cannot heartbeat, poll policy, or ingest alerts; history is
    # preserved so the audit trail and existing alerts remain queryable.
    decommissioned_at = Column(DateTime, nullable=True)

    organization = relationship('Organization', back_populates='agents')
    alerts = relationship('Alert', back_populates='agent')


class Policy(Base):
    """A versioned policy bundle assigned to an organization.

    Agents poll `/v1/agents/{id}/policy` to fetch the latest active policy
    for their org. Only one policy per org is `active=True` at a time;
    activating a new one deactivates the previous active row inside a
    single transaction (see `repositories/policies.py`).
    """

    __tablename__ = 'policies'

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    version = Column(String(64), nullable=False)
    rules = Column(JSONType, nullable=False, default=dict)
    description = Column(String(500), nullable=True)
    active = Column(
        Boolean, nullable=False, default=False, index=True, server_default=text('false')
    )
    created_at = Column(
        DateTime, default=_utcnow_naive, nullable=False, server_default=_UTCNOW_SERVER_DEFAULT
    )

    organization = relationship('Organization', back_populates='policies')

    __table_args__ = (
        UniqueConstraint('org_id', 'version', name='uq_policies_org_version'),
        # At most one active policy per org, enforced at the DB level. The
        # production index is created by migration 0003; this ORM declaration
        # backs the SQLite test schema so the one-active invariant holds there
        # too (mirrors `uq_model_artifacts_one_active_per_org`). The `*_where`
        # clauses scope uniqueness to active rows only, so an org may still
        # hold many inactive policies. The repository's deactivate-then-activate
        # also guards the invariant on the write path.
        Index(
            'uq_policies_one_active_per_org',
            'org_id',
            unique=True,
            postgresql_where=text('active'),
            sqlite_where=text('active'),
        ),
    )


class Alert(Base):
    """An event ingested from an agent — typically an inference or drift event.

    `idempotency_key` is unique per `(agent_id, idempotency_key)` so retries
    from the agent (after a network hiccup) don't double-store. `payload`
    is the full event the agent submitted; the indexed columns
    (`kind`, `severity`, `label`, `proba`, `ts`) are the search dimensions
    the console needs.
    """

    __tablename__ = 'alerts'

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    agent_id = Column(String(36), ForeignKey('agents.id'), nullable=False, index=True)
    idempotency_key = Column(String(64), nullable=False)
    kind = Column(String(64), nullable=False, index=True)
    severity = Column(
        String(16), nullable=False, default='info', index=True, server_default='info'
    )
    label = Column(Integer, nullable=True)
    proba = Column(Float, nullable=True)
    ts = Column(Integer, nullable=True, index=True)  # epoch seconds reported by agent
    received_at = Column(
        DateTime,
        default=_utcnow_naive,
        nullable=False,
        index=True,
        server_default=_UTCNOW_SERVER_DEFAULT,
    )
    payload = Column(JSONType, nullable=False, default=dict)
    state = Column(String(16), nullable=False, default='new', index=True, server_default='new')
    # Operator-attached triage note. Free-form text capped server-side at
    # 2000 chars so a runaway client can't bloat the row.
    note = Column(String(2000), nullable=True)
    # Coarse signature derived at ingest time. Distinct events with the
    # same `(agent_id, fingerprint)` collapse onto a single row whose
    # `occurrence_count` increments and `last_seen_at` advances. Triaged
    # rows (`resolved` / `suppressed`) are not re-extended; a fresh
    # alert is created instead so a re-occurrence after resolution is
    # surfaced explicitly.
    #
    # No standalone index: every access path filters `(agent_id, fingerprint)`
    # together, covered by the composite `ix_alerts_agent_fingerprint_received`
    # (migration 0019). A bare `index=True` here would emit a phantom
    # `ix_alerts_fingerprint` no migration ever created — ORM/migration drift.
    fingerprint = Column(String(64), nullable=True)
    occurrence_count = Column(Integer, nullable=False, default=1, server_default='1')
    last_seen_at = Column(DateTime, nullable=True)
    # Free-form operator name (slug or email) the alert is routed to.
    # `None` means unassigned. Bounded at 120 chars so the column stays
    # cheap to index without truncating long external IDs.
    assignee = Column(String(120), nullable=True, index=True)

    organization = relationship('Organization', back_populates='alerts')
    agent = relationship('Agent', back_populates='alerts')

    __table_args__ = (
        UniqueConstraint(
            'agent_id', 'idempotency_key', name='uq_alerts_agent_idempotency'
        ),
    )


class AuditEvent(Base):
    """Append-only audit record for org-token mutations.

    Every operator-initiated change (policy CRUD, alert state changes,
    token rotations) writes one row here. The table is intentionally
    write-once: there is no update path. `details` carries the
    structured before/after delta so a reviewer can reconstruct the
    intent of the change without re-running the request.
    """

    __tablename__ = 'audit_events'

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    ts = Column(
        DateTime,
        default=_utcnow_naive,
        nullable=False,
        index=True,
        server_default=_UTCNOW_SERVER_DEFAULT,
    )
    actor = Column(String(64), nullable=False, default='org_token', server_default='org_token')
    action = Column(String(64), nullable=False, index=True)
    target_type = Column(String(32), nullable=True)
    target_id = Column(String(64), nullable=True)
    details = Column(JSONType, nullable=False, default=dict)


class AgentProbe(Base):
    """One operator-issued inspection request for an agent.

    Lifecycle: `pending` (queued) → `dispatched` (agent has fetched it)
    → `completed` / `failed`. Anything still `pending` past
    `expires_at` is swept to `expired` so a long-offline agent doesn't
    suddenly run a stale order. The `params` payload is probe-specific
    JSON; the `result` payload is whatever the agent's handler chose to
    return.
    """

    __tablename__ = 'agent_probes'

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    agent_id = Column(String(36), ForeignKey('agents.id'), nullable=False)
    kind = Column(String(64), nullable=False)
    params = Column(JSONType, nullable=False, default=dict)
    status = Column(String(16), nullable=False, default='pending', server_default='pending')
    requested_by = Column(
        String(64), nullable=False, default='operator', server_default='operator'
    )
    requested_at = Column(
        DateTime, default=_utcnow_naive, nullable=False, server_default=_UTCNOW_SERVER_DEFAULT
    )
    expires_at = Column(DateTime, nullable=False)
    dispatched_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    result = Column(JSONType, nullable=True)
    error = Column(String(2000), nullable=True)

    __table_args__ = (
        # Mirror the production indexes (migration 0014) so the ORM-built
        # SQLite test schema and `target_metadata` drift detection agree.
        Index('ix_agent_probes_agent_status', 'agent_id', 'status'),
        Index('ix_agent_probes_status_expires_at', 'status', 'expires_at'),
        Index('ix_agent_probes_agent_requested_at', 'agent_id', 'requested_at'),
    )


class AlertSavedView(Base):
    """Named filter preset saved against an org.

    Stores the query string the SPA assembles for `/alerts?...` so the
    operator can jump to a common slice with one click ("My critical
    inbox", "Yesterday's high-severity inference"). Per-org bounded list
    — the API caps at 20 per org so the table can't be used as a
    free-form key/value store.
    """

    __tablename__ = 'alert_saved_views'

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    # `server_default` mirrors migration 0023 so an ORM-built schema and a
    # migration-built schema agree on the column default at the DB level.
    query = Column(String(1000), nullable=False, default='', server_default='')
    # `server_default` mirrors migration 0025 (0023 shipped this NOT NULL column
    # with no DB default, so a raw INSERT violated NOT NULL — the gap 0019
    # closed for the other timestamp columns). 0025 backfills it on Postgres.
    created_at = Column(
        DateTime, default=_utcnow_naive, nullable=False, server_default=_UTCNOW_SERVER_DEFAULT
    )

    __table_args__ = (
        UniqueConstraint('org_id', 'name', name='uq_alert_saved_views_org_name'),
    )


class AlertSuppressionRule(Base):
    """Org-scoped matcher that auto-transitions matching incoming alerts.

    Each rule narrows by any subset of `(kind, severity, agent_id,
    payload substring)`; an empty matcher would match everything, so
    creation requires at least one non-null criterion. Matching alerts
    are moved to `target_state` (default `suppressed`) at ingest time
    and tagged with `reason` in their `note`. Rules can be paused via
    `active=False` or expired via `expires_at`.
    """

    __tablename__ = 'alert_suppression_rules'

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    match_kind = Column(String(64), nullable=True)
    match_severity = Column(String(16), nullable=True)
    match_agent_id = Column(String(36), nullable=True)
    match_payload_substring = Column(String(200), nullable=True)
    target_state = Column(
        String(16), nullable=False, default='suppressed', server_default='suppressed'
    )
    reason = Column(String(500), nullable=True)
    active = Column(Boolean, nullable=False, default=True, server_default=text('true'))
    created_at = Column(
        DateTime, default=_utcnow_naive, nullable=False, server_default=_UTCNOW_SERVER_DEFAULT
    )
    expires_at = Column(DateTime, nullable=True)


class ResponsePolicy(Base):
    """Org-scoped auto-response policy consulted at alert ingest time.

    When an ingested alert in state `new` matches every non-null matcher
    on an `enabled` policy, the service enqueues the configured probe or
    action on the alert's agent — reusing the same `agent_probes` queue
    the operator drives manually. The whole layer defaults OFF: a fresh
    policy is `enabled=False, dry_run=True`, so nothing auto-fires until
    an operator explicitly flips both. `dry_run` policies only emit an
    audit row describing what *would* have fired — the tuning mode.

    `action_params` is the literal params template; `params_from_payload`
    maps a probe param name to a dotted path resolved against the alert
    payload at fire time and merged over the template (e.g.
    `{"pid": "features.offending_pid"}`).
    """

    __tablename__ = 'response_policies'

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    # Matchers — any subset; at least one is non-null at creation. Every
    # non-null matcher must match for the policy to fire.
    match_kind = Column(String(64), nullable=True)
    match_severity = Column(String(16), nullable=True)
    match_min_proba = Column(Float, nullable=True)
    match_driver = Column(String(200), nullable=True)
    # Action to enqueue. `action_kind` is validated against
    # ALLOWED_PROBE_KINDS at the schema layer.
    action_kind = Column(String(64), nullable=False)
    action_params = Column(JSONType, nullable=False, default=dict)
    params_from_payload = Column(JSONType, nullable=False, default=dict)
    # Controls. Default safety: disabled + dry-run.
    enabled = Column(
        Boolean, nullable=False, default=False, index=True, server_default=text('false')
    )
    dry_run = Column(Boolean, nullable=False, default=True, server_default=text('true'))
    rate_limit_per_hour = Column(Integer, nullable=False, default=10, server_default='10')
    ttl_secs = Column(Integer, nullable=False, default=300, server_default='300')
    created_at = Column(
        DateTime, default=_utcnow_naive, nullable=False, server_default=_UTCNOW_SERVER_DEFAULT
    )


class ThreatIndicator(Base):
    """Org-scoped threat-intel indicator-of-compromise (IOC).

    Operators import indicators (file hashes, domains, IPs) via the
    admin API; agents poll the org's *active* set from
    `GET /v1/agents/{id}/iocs` and cache it locally to flag matching
    activity. The `(org_id, ioc_type, value)` unique constraint makes
    the importer idempotent — re-importing the same indicator upserts
    rather than duplicating. `active=False` retires an indicator without
    deleting its history.
    """

    __tablename__ = 'threat_indicators'

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    ioc_type = Column(String(16), nullable=False)
    value = Column(String(512), nullable=False, index=True)
    severity = Column(String(16), nullable=False, default='high', server_default='high')
    mitre = Column(String(32), nullable=True)
    description = Column(String(500), nullable=True)
    active = Column(
        Boolean, nullable=False, default=True, index=True, server_default=text('true')
    )
    # Provenance: 'operator' for hand-entered, 'feed:<name>' for imported
    # intel. Lets a feed re-sync replace only its own rows and lets operators
    # tell curated indicators from third-party ones.
    source = Column(
        String(64), nullable=False, default='operator', index=True, server_default='operator'
    )
    # Whether this indicator may drive synchronous EXEC PREVENTION (the agent's
    # fanotify guard), not just detection. Default False so importing a feed
    # never auto-blocks execution fleet-wide until an operator deliberately
    # promotes the indicator. Detection/alerting uses all active indicators
    # regardless of this flag.
    enforce = Column(Boolean, nullable=False, default=False, server_default=text('false'))
    created_at = Column(
        DateTime, default=_utcnow_naive, nullable=False, server_default=_UTCNOW_SERVER_DEFAULT
    )

    __table_args__ = (
        UniqueConstraint(
            'org_id', 'ioc_type', 'value', name='uq_threat_indicators_org_type_value'
        ),
    )


class ModelArtifact(Base):
    """A versioned detector-model artifact in the org's model registry.

    The agent's verdict model (a pure-Python logistic regression) is
    retrained on-backend from production telemetry: feature vectors come
    from `inference` alerts, labels are derived by *corroboration* — an
    inference tick is malicious if the same agent fired an IOA/IOC/memory
    detector hit nearby, benign on a host with no hits at all
    (semi-supervised; the ambiguous middle stays unlabeled).

    A retrain produces a `candidate`; it never affects agents until an
    operator `promote`s it to `active` (mirrors the IOC detect-only/enforce
    gate — an automated pipeline never silently changes every agent's
    detector). At most one `active` artifact exists per org; promoting a new
    one `archive`s the prior active. `content` is the full model JSON the
    agent's updater downloads; `sha256` is its canonical-form checksum, which
    the updater verifies and the agent endpoint returns as a strong ETag.
    """

    __tablename__ = 'model_artifacts'

    id = Column(Integer, primary_key=True, autoincrement=True)
    org_id = Column(Integer, ForeignKey('organizations.id'), nullable=False, index=True)
    status = Column(
        String(16), nullable=False, default='candidate', index=True, server_default='candidate'
    )
    # Full model dict: feature_names / weights / bias / feature_means /
    # feature_stds / threshold — exactly what LightweightLogisticModel loads.
    content = Column(JSONType, nullable=False, default=dict)
    # sha256 of the canonical (sorted, compact) JSON serialization of `content`,
    # so the agent updater's checksum verification has a stable target.
    sha256 = Column(String(64), nullable=False, index=True)
    # Held-out metrics + dataset provenance (label policy, window, counts).
    metrics = Column(JSONType, nullable=False, default=dict)
    n_samples = Column(Integer, nullable=False, default=0, server_default='0')
    n_positive = Column(Integer, nullable=False, default=0, server_default='0')
    n_negative = Column(Integer, nullable=False, default=0, server_default='0')
    notes = Column(String(500), nullable=True)
    created_at = Column(
        DateTime,
        default=_utcnow_naive,
        nullable=False,
        index=True,
        server_default=_UTCNOW_SERVER_DEFAULT,
    )
    promoted_at = Column(DateTime, nullable=True)

    __table_args__ = (
        # At most one active artifact per org, enforced at the DB level
        # (mirrors `uq_policies_one_active_per_org`). The production index is
        # created by migration 0019; this ORM declaration backs the SQLite test
        # schema. The `*_where` clauses scope uniqueness to active rows only, so
        # an org may still hold many candidate/archived artifacts — without them
        # the `unique=True` index would (wrongly) forbid more than one artifact
        # per org entirely. The repository's Python archive-loop guards the
        # invariant on the write path too.
        Index(
            'uq_model_artifacts_one_active_per_org',
            'org_id',
            unique=True,
            postgresql_where=text("status = 'active'"),
            sqlite_where=text("status = 'active'"),
        ),
    )
