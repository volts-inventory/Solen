"""alert_saved_views.created_at server default

`alert_saved_views` (migration 0023) shipped a NOT NULL `created_at` with no
DB-level `server_default` — the exact gap 0019 closed for every other timestamp
column. A raw INSERT that bypasses the ORM (which fills the Python default)
would violate NOT NULL. Backfill the same `timezone('utc', now())` naive-UTC
server default used by 0019 so the migration-built schema matches the ORM
(which now declares it too) and a raw insert succeeds.

Revision ID: 0025_saved_view_created_at_default
Revises: 0024_alert_assignee
Create Date: 2026-06-04 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0025_saved_view_created_at_default'
down_revision = '0024_alert_assignee'
branch_labels = None
depends_on = None


def upgrade():
    op.alter_column(
        'alert_saved_views',
        'created_at',
        server_default=sa.text("timezone('utc', now())"),
        existing_type=sa.DateTime(),
        existing_nullable=False,
    )


def downgrade():
    op.alter_column(
        'alert_saved_views',
        'created_at',
        server_default=None,
        existing_type=sa.DateTime(),
        existing_nullable=False,
    )
