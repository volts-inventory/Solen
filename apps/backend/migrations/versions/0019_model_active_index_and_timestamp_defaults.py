"""model-artifact active invariant, alert-coalesce index, timestamp defaults

Three production-only schema hardenings (the test suite runs against the ORM,
not these migrations):

* **At most one active model per org** — a partial unique index on
  `model_artifacts(org_id) WHERE status='active'`, mirroring
  `uq_policies_one_active_per_org` from 0003. The repository's Python
  archive-loop guards the invariant on SQLite; this catches any race the ORM
  layer misses under Postgres so `promote()` can surface a clean conflict.
* **Alert-coalesce index** — a composite index on
  `alerts(agent_id, fingerprint, received_at)` supporting the hot
  fingerprint-coalesce / history lookup. This supersedes the narrower
  `ix_alerts_agent_fingerprint` (agent_id, fingerprint) from 0011 — a query
  can use the leading columns of the composite — so that redundant index is
  dropped here (and recreated on downgrade).
* **Server-side timestamp defaults** — the NOT NULL `created_at`/`ts`/
  `requested_at`/`received_at` columns carry only a Python-side `default` on
  the ORM, so a raw `INSERT` that bypasses the ORM would violate NOT NULL. Add
  a `timezone('utc', now())` server default to every such column so the
  database fills them in. We use naive-UTC (not bare `now()`) to match the
  Python
  `_utcnow_naive` default — a bare `now()` would drift to the session's local
  tz on a non-UTC server and store a naive timestamp in the wrong zone.

Revision ID: 0019_model_active_index_and_timestamp_defaults
Revises: 0018_model_artifacts
Create Date: 2026-06-03 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0019_model_active_index_and_timestamp_defaults'
down_revision = '0018_model_artifacts'
branch_labels = None
depends_on = None


# NOT NULL DateTime columns created via earlier migrations that only had a
# Python-side default. `timezone('utc', now())` is evaluated by the DB,
# closing the gap for any insert path that bypasses the ORM, and stays
# naive-UTC to match the ORM's `_utcnow_naive` default regardless of the
# session timezone.
_TIMESTAMP_DEFAULTS = (
    ('organizations', 'created_at'),      # 0001
    ('agents', 'created_at'),             # 0001
    ('policies', 'created_at'),           # 0003
    ('alerts', 'received_at'),            # 0003
    ('threat_indicators', 'created_at'),  # 0016
    ('model_artifacts', 'created_at'),    # 0018
    ('audit_events', 'ts'),               # 0005
    ('alert_suppression_rules', 'created_at'),  # 0010
    ('agent_probes', 'requested_at'),     # 0014
    ('response_policies', 'created_at'),  # 0015
)


def upgrade():
    # At most one active model artifact per org (Postgres partial unique index).
    op.create_index(
        'uq_model_artifacts_one_active_per_org',
        'model_artifacts',
        ['org_id'],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
    )

    # Composite index for the hot alert fingerprint-coalesce / history query.
    op.create_index(
        'ix_alerts_agent_fingerprint_received',
        'alerts',
        ['agent_id', 'fingerprint', 'received_at'],
        unique=False,
    )

    # Drop the now-redundant (agent_id, fingerprint) index from 0011: the
    # composite above has the same leading columns, so any query that used it
    # can use the composite instead.
    op.drop_index('ix_alerts_agent_fingerprint', table_name='alerts')

    # Backfill server-side defaults on NOT NULL timestamp columns. naive-UTC to
    # match the ORM default and avoid session-tz drift on a bare now().
    for table, column in _TIMESTAMP_DEFAULTS:
        op.alter_column(
            table,
            column,
            server_default=sa.text("timezone('utc', now())"),
            existing_type=sa.DateTime(),
            existing_nullable=False,
        )


def downgrade():
    for table, column in _TIMESTAMP_DEFAULTS:
        op.alter_column(
            table,
            column,
            server_default=None,
            existing_type=sa.DateTime(),
            existing_nullable=False,
        )
    # Recreate the (agent_id, fingerprint) index dropped in upgrade().
    op.create_index(
        'ix_alerts_agent_fingerprint',
        'alerts',
        ['agent_id', 'fingerprint'],
        unique=False,
    )
    op.drop_index('ix_alerts_agent_fingerprint_received', table_name='alerts')
    op.drop_index('uq_model_artifacts_one_active_per_org', table_name='model_artifacts')
