"""alert triage state

Adds the `alerts.state` column for operator triage workflows. Existing
rows backfill to `'new'` so the column can be `NOT NULL` without an
extra migration step. An index on `state` keeps the
"unresolved alerts" filter cheap.

Revision ID: 0004_alert_state
Revises: 0003_alerts_and_policies
Create Date: 2026-05-10 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0004_alert_state'
down_revision = '0003_alerts_and_policies'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'alerts',
        sa.Column('state', sa.String(length=16), nullable=False, server_default='new'),
    )
    op.create_index('ix_alerts_state', 'alerts', ['state'], unique=False)


def downgrade():
    op.drop_index('ix_alerts_state', table_name='alerts')
    op.drop_column('alerts', 'state')
