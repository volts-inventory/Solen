"""org quiet-hours webhook gating

Adds two nullable integer columns to `organizations` that define the
quiet-hours window during which non-critical webhook deliveries are
suppressed. Hours are 0..23 in UTC; a window that wraps midnight is
expressed with `start > end` (e.g. `start=22, end=7` = 22:00..07:00).
Both `NULL` opts the org out — webhooks fire whenever
`webhook_min_severity` is hit, same as before.

Revision ID: 0013_org_quiet_hours
Revises: 0012_org_retention
Create Date: 2026-05-13 00:00:03
"""

from alembic import op
import sqlalchemy as sa


revision = '0013_org_quiet_hours'
down_revision = '0012_org_retention'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('organizations', sa.Column('webhook_quiet_hours_start', sa.Integer(), nullable=True))
    op.add_column('organizations', sa.Column('webhook_quiet_hours_end', sa.Integer(), nullable=True))


def downgrade():
    op.drop_column('organizations', 'webhook_quiet_hours_end')
    op.drop_column('organizations', 'webhook_quiet_hours_start')
