"""alert suppression rules

Adds the `alert_suppression_rules` table. Each row is an org-scoped
matcher (kind / severity / agent_id / payload substring) that auto-
transitions matching incoming alerts to `target_state` (default
`suppressed`) at ingest time, with an optional expiry.

Revision ID: 0010_alert_suppression_rules
Revises: 0009_agent_decommission
Create Date: 2026-05-13 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0010_alert_suppression_rules'
down_revision = '0009_agent_decommission'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'alert_suppression_rules',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('match_kind', sa.String(length=64), nullable=True),
        sa.Column('match_severity', sa.String(length=16), nullable=True),
        sa.Column('match_agent_id', sa.String(length=36), nullable=True),
        sa.Column('match_payload_substring', sa.String(length=200), nullable=True),
        sa.Column('target_state', sa.String(length=16), nullable=False, server_default='suppressed'),
        sa.Column('reason', sa.String(length=500), nullable=True),
        sa.Column('active', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=True),
    )
    op.create_index(
        'ix_alert_suppression_rules_org_id',
        'alert_suppression_rules',
        ['org_id'],
        unique=False,
    )


def downgrade():
    op.drop_index('ix_alert_suppression_rules_org_id', table_name='alert_suppression_rules')
    op.drop_table('alert_suppression_rules')
