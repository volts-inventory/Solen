"""alert assignee

Adds a free-form `assignee` column to `alerts` so an operator can route
an open alert to a named teammate. The column is nullable — pre-feature
rows stay un-assigned, exactly as they were.

Revision ID: 0024_alert_assignee
Revises: 0023_alert_saved_views
Create Date: 2026-05-15 00:00:02
"""

from alembic import op
import sqlalchemy as sa


revision = '0024_alert_assignee'
down_revision = '0023_alert_saved_views'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('alerts', sa.Column('assignee', sa.String(length=120), nullable=True))
    op.create_index('ix_alerts_assignee', 'alerts', ['assignee'])


def downgrade():
    op.drop_index('ix_alerts_assignee', table_name='alerts')
    op.drop_column('alerts', 'assignee')
