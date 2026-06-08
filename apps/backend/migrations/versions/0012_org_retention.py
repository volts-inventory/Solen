"""org alert retention policy

Adds `alert_retention_days` to `organizations` so the background
retention scheduler knows how many days of alerts each tenant wants
to keep. `NULL` means "keep forever" — the operator opted out — and
matches the historical behavior before the scheduler shipped.

Revision ID: 0012_org_retention
Revises: 0011_alert_fingerprint
Create Date: 2026-05-13 00:00:02
"""

from alembic import op
import sqlalchemy as sa


revision = '0012_org_retention'
down_revision = '0011_alert_fingerprint'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'organizations',
        sa.Column('alert_retention_days', sa.Integer(), nullable=True),
    )


def downgrade():
    op.drop_column('organizations', 'alert_retention_days')
