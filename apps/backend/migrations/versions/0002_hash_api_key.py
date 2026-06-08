"""hash api_key column

Renames `agents.api_key` to `agents.api_key_hash` and widens the column to
hold an argon2 hash (~100 chars). Existing rows (if any) are dropped — the
plaintext API keys we previously stored cannot be recovered, so agents must
re-enroll. This is acceptable pre-1.0; production deployments should
provision fresh agents after the upgrade.

Revision ID: 0002_hash_api_key
Revises: 0001_initial
Create Date: 2026-05-10 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0002_hash_api_key'
down_revision = '0001_initial'
branch_labels = None
depends_on = None


def upgrade():
    # Plaintext API keys are unrecoverable; clear any existing agent rows so
    # they re-enroll under the new hashed scheme.
    op.execute('DELETE FROM agents')

    op.drop_index('ix_agents_api_key', table_name='agents')
    op.alter_column(
        'agents',
        'api_key',
        new_column_name='api_key_hash',
        existing_type=sa.String(length=128),
        type_=sa.String(length=255),
    )


def downgrade():
    op.alter_column(
        'agents',
        'api_key_hash',
        new_column_name='api_key',
        existing_type=sa.String(length=255),
        type_=sa.String(length=128),
    )
    op.create_index('ix_agents_api_key', 'agents', ['api_key'], unique=False)
