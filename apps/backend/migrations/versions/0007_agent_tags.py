"""agent tags column

Adds a JSON `tags` column to `agents`. Existing rows backfill to an
empty list so the column can be `NOT NULL` without a separate
migration step.

Revision ID: 0007_agent_tags
Revises: 0006_org_token_rotation
Create Date: 2026-05-10 00:00:00
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = '0007_agent_tags'
down_revision = '0006_org_token_rotation'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'agents',
        sa.Column(
            'tags',
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )


def downgrade():
    op.drop_column('agents', 'tags')
