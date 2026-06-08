"""alerts and policies tables

Adds the `alerts` and `policies` tables that back the alert ingestion
API and policy distribution. Existing rows in `agents` and
`organizations` are untouched.

JSON columns use Postgres `JSONB` in production (binary, indexable) and
SQLite's `JSON` (text-encoded) in tests via SQLAlchemy variants. The
migration uses `JSONB` directly because Alembic only runs against the
Postgres deployment; tests run against the ORM, not the migration.

The single-active-policy invariant is enforced at the database level
via a partial unique index on `(org_id) WHERE active`. SQLite supports
partial indexes too, but we only assert the invariant in the
production migration — the ORM layer guards it for tests.

Revision ID: 0003_alerts_and_policies
Revises: 0002_hash_api_key
Create Date: 2026-05-10 00:00:00
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = '0003_alerts_and_policies'
down_revision = '0002_hash_api_key'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'policies',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('version', sa.String(length=64), nullable=False),
        sa.Column('rules', postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column('description', sa.String(length=500), nullable=True),
        sa.Column('active', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.UniqueConstraint('org_id', 'version', name='uq_policies_org_version'),
    )
    op.create_index('ix_policies_org_id', 'policies', ['org_id'], unique=False)
    op.create_index('ix_policies_active', 'policies', ['active'], unique=False)
    # Partial unique index: at most one active policy per org. Catches
    # any race the ORM layer misses.
    op.create_index(
        'uq_policies_one_active_per_org',
        'policies',
        ['org_id'],
        unique=True,
        postgresql_where=sa.text('active'),
    )

    op.create_table(
        'alerts',
        sa.Column('id', sa.String(length=36), primary_key=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('agent_id', sa.String(length=36), sa.ForeignKey('agents.id'), nullable=False),
        sa.Column('idempotency_key', sa.String(length=64), nullable=False),
        sa.Column('kind', sa.String(length=64), nullable=False),
        sa.Column('severity', sa.String(length=16), nullable=False, server_default='info'),
        sa.Column('label', sa.Integer(), nullable=True),
        sa.Column('proba', sa.Float(), nullable=True),
        sa.Column('ts', sa.Integer(), nullable=True),
        sa.Column('received_at', sa.DateTime(), nullable=False),
        sa.Column('payload', postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.UniqueConstraint('agent_id', 'idempotency_key', name='uq_alerts_agent_idempotency'),
    )
    op.create_index('ix_alerts_org_id', 'alerts', ['org_id'], unique=False)
    op.create_index('ix_alerts_agent_id', 'alerts', ['agent_id'], unique=False)
    op.create_index('ix_alerts_kind', 'alerts', ['kind'], unique=False)
    op.create_index('ix_alerts_severity', 'alerts', ['severity'], unique=False)
    op.create_index('ix_alerts_ts', 'alerts', ['ts'], unique=False)
    op.create_index('ix_alerts_received_at', 'alerts', ['received_at'], unique=False)


def downgrade():
    op.drop_index('ix_alerts_received_at', table_name='alerts')
    op.drop_index('ix_alerts_ts', table_name='alerts')
    op.drop_index('ix_alerts_severity', table_name='alerts')
    op.drop_index('ix_alerts_kind', table_name='alerts')
    op.drop_index('ix_alerts_agent_id', table_name='alerts')
    op.drop_index('ix_alerts_org_id', table_name='alerts')
    op.drop_table('alerts')
    op.drop_index('uq_policies_one_active_per_org', table_name='policies')
    op.drop_index('ix_policies_active', table_name='policies')
    op.drop_index('ix_policies_org_id', table_name='policies')
    op.drop_table('policies')
