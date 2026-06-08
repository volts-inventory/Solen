"""organization token rotation grace columns

Adds two columns to `organizations` so a rotated-out org token keeps
authenticating for a short grace window. Existing rows backfill to
NULL, which `resolve_org_by_token` treats as "no previous token" — so
the change is safe to apply without downtime.

Revision ID: 0006_org_token_rotation
Revises: 0005_audit_events
Create Date: 2026-05-10 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0006_org_token_rotation'
down_revision = '0005_audit_events'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'organizations',
        sa.Column('prev_org_token', sa.String(length=128), nullable=True),
    )
    op.add_column(
        'organizations',
        sa.Column('prev_org_token_expires_at', sa.DateTime(), nullable=True),
    )
    op.create_index(
        'ix_organizations_prev_org_token',
        'organizations',
        ['prev_org_token'],
        unique=False,
    )


def downgrade():
    op.drop_index('ix_organizations_prev_org_token', table_name='organizations')
    op.drop_column('organizations', 'prev_org_token_expires_at')
    op.drop_column('organizations', 'prev_org_token')
