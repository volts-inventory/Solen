"""agent decommission column

Adds a nullable `decommissioned_at` timestamp to `agents`. Once set the
agent's API key stops authenticating; the row stays in place so its
history (alerts, audit records) remains queryable.

Revision ID: 0009_agent_decommission
Revises: 0008_alert_note
Create Date: 2026-05-12 00:00:01
"""

from alembic import op
import sqlalchemy as sa


revision = '0009_agent_decommission'
down_revision = '0008_alert_note'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'agents',
        sa.Column('decommissioned_at', sa.DateTime(), nullable=True),
    )


def downgrade():
    op.drop_column('agents', 'decommissioned_at')
