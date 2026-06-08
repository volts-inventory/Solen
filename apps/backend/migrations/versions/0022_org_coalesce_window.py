"""per-org alert fingerprint coalesce window

Adds `coalesce_window_secs` to `organizations`. While the column is
NULL we fall back to the global default (24h) so existing deployments
behave identically. Operators that want noisier or quieter coalescing
can set a per-org override from the admin API.

Revision ID: 0022_org_coalesce_window
Revises: 0021_jsonb_and_probe_indexes
Create Date: 2026-05-15 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0022_org_coalesce_window'
down_revision = '0021_jsonb_and_probe_indexes'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'organizations',
        sa.Column('coalesce_window_secs', sa.Integer(), nullable=True),
    )


def downgrade():
    op.drop_column('organizations', 'coalesce_window_secs')
