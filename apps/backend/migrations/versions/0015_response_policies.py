"""auto-response policies

Adds the `response_policies` table that backs the opt-in, org-scoped
auto-response layer. When an ingested alert in state `new` matches every
non-null matcher on an `enabled` policy, the backend enqueues the
configured probe/action onto the existing `agent_probes` queue. The
layer defaults OFF (`enabled=False, dry_run=True`) so nothing auto-fires
until an operator explicitly opts in.

Revision ID: 0015_response_policies
Revises: 0014_agent_probes
Create Date: 2026-06-03 00:00:00
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = '0015_response_policies'
down_revision = '0014_agent_probes'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'response_policies',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('match_kind', sa.String(length=64), nullable=True),
        sa.Column('match_severity', sa.String(length=16), nullable=True),
        sa.Column('match_min_proba', sa.Float(), nullable=True),
        sa.Column('match_driver', sa.String(length=200), nullable=True),
        sa.Column('action_kind', sa.String(length=64), nullable=False),
        # JSONB on Postgres to match the ORM (`JSONType` -> JSONB variant).
        sa.Column('action_params', postgresql.JSONB(), nullable=False),
        sa.Column('params_from_payload', postgresql.JSONB(), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('dry_run', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('rate_limit_per_hour', sa.Integer(), nullable=False, server_default='10'),
        sa.Column('ttl_secs', sa.Integer(), nullable=False, server_default='300'),
        sa.Column('created_at', sa.DateTime(), nullable=False),
    )
    op.create_index('ix_response_policies_org_id', 'response_policies', ['org_id'], unique=False)
    op.create_index(
        'ix_response_policies_enabled', 'response_policies', ['enabled'], unique=False
    )


def downgrade():
    op.drop_index('ix_response_policies_enabled', table_name='response_policies')
    op.drop_index('ix_response_policies_org_id', table_name='response_policies')
    op.drop_table('response_policies')
