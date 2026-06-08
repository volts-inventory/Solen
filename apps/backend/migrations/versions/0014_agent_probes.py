"""agent live-inspection probes

Adds the `agent_probes` table that backs the operator's "look at this
host right now" surface. Each row is a single command an operator (or
the system) wants the agent to execute on its host: a read-only probe
(`probe.processes`, `probe.connections`, …) or a mutating action
(`action.kill_pid`, `action.quarantine_file`).

The agent polls `GET /v1/agents/{id}/probes/pending` on each tick and
posts the result to `POST /v1/agents/{id}/probes/{probe_id}/result`.
Probes left in `pending` past `expires_at` are swept by the same
endpoint so a long-offline agent doesn't suddenly run a stale order.

Revision ID: 0014_agent_probes
Revises: 0013_org_quiet_hours
Create Date: 2026-05-13 00:00:04
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = '0014_agent_probes'
down_revision = '0013_org_quiet_hours'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'agent_probes',
        sa.Column('id', sa.String(length=36), primary_key=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('agent_id', sa.String(length=36), sa.ForeignKey('agents.id'), nullable=False),
        sa.Column('kind', sa.String(length=64), nullable=False),
        # JSONB on Postgres to match the ORM (`JSONType` -> JSONB variant);
        # generic sa.JSON() drifts from the model's column type.
        sa.Column('params', postgresql.JSONB(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='pending'),
        sa.Column('requested_by', sa.String(length=64), nullable=False, server_default='operator'),
        sa.Column('requested_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('dispatched_at', sa.DateTime(), nullable=True),
        sa.Column('completed_at', sa.DateTime(), nullable=True),
        sa.Column('result', postgresql.JSONB(), nullable=True),
        sa.Column('error', sa.String(length=2000), nullable=True),
    )
    op.create_index(
        'ix_agent_probes_agent_status',
        'agent_probes',
        ['agent_id', 'status'],
        unique=False,
    )
    op.create_index('ix_agent_probes_org_id', 'agent_probes', ['org_id'], unique=False)
    # Supports `expire_overdue` (status='pending' AND expires_at < now) and the
    # claim ordering scan.
    op.create_index(
        'ix_agent_probes_status_expires_at',
        'agent_probes',
        ['status', 'expires_at'],
        unique=False,
    )
    # Supports `list_for_agent` ordering (agent_id, requested_at desc).
    op.create_index(
        'ix_agent_probes_agent_requested_at',
        'agent_probes',
        ['agent_id', 'requested_at'],
        unique=False,
    )


def downgrade():
    op.drop_index('ix_agent_probes_agent_requested_at', table_name='agent_probes')
    op.drop_index('ix_agent_probes_status_expires_at', table_name='agent_probes')
    op.drop_index('ix_agent_probes_org_id', table_name='agent_probes')
    op.drop_index('ix_agent_probes_agent_status', table_name='agent_probes')
    op.drop_table('agent_probes')
