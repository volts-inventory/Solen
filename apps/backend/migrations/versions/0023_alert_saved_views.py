"""alert saved filter views

Per-org named filter presets the SPA renders as quick-pick chips on
the alerts page. The unique constraint on `(org_id, name)` keeps the
list browsable; the bounded count is enforced at the API layer.

Revision ID: 0023_alert_saved_views
Revises: 0022_org_coalesce_window
Create Date: 2026-05-15 00:00:01
"""

from alembic import op
import sqlalchemy as sa


revision = '0023_alert_saved_views'
down_revision = '0022_org_coalesce_window'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'alert_saved_views',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('query', sa.String(length=1000), nullable=False, server_default=''),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.UniqueConstraint('org_id', 'name', name='uq_alert_saved_views_org_name'),
    )
    op.create_index(
        'ix_alert_saved_views_org_id',
        'alert_saved_views',
        ['org_id'],
    )


def downgrade():
    op.drop_index('ix_alert_saved_views_org_id', table_name='alert_saved_views')
    op.drop_table('alert_saved_views')
