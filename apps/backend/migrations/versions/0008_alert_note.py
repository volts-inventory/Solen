"""alert triage note column

Adds an optional `note` column to `alerts` so operators can attach a
free-form context string when triaging.

Revision ID: 0008_alert_note
Revises: 0007_agent_tags
Create Date: 2026-05-12 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0008_alert_note'
down_revision = '0007_agent_tags'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'alerts',
        sa.Column('note', sa.String(length=2000), nullable=True),
    )


def downgrade():
    op.drop_column('alerts', 'note')
