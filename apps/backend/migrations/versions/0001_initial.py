"""
initial schema

Revision ID: 0001_initial
Revises: 
Create Date: 2025-10-15 00:00:00
"""

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '0001_initial'
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'organizations',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('name', sa.String(length=200), nullable=False),
        sa.Column('org_token', sa.String(length=128), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
    )
    op.create_index('ix_organizations_org_token', 'organizations', ['org_token'], unique=True)

    op.create_table(
        'agents',
        sa.Column('id', sa.String(length=36), primary_key=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('hostname', sa.String(length=255), nullable=False),
        sa.Column('os', sa.String(length=100), nullable=True),
        sa.Column('api_key', sa.String(length=128), nullable=False),
        sa.Column('policy_version', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_agents_org_id', 'agents', ['org_id'], unique=False)
    op.create_index('ix_agents_api_key', 'agents', ['api_key'], unique=False)


def downgrade():
    op.drop_index('ix_agents_api_key', table_name='agents')
    op.drop_index('ix_agents_org_id', table_name='agents')
    op.drop_table('agents')
    op.drop_index('ix_organizations_org_token', table_name='organizations')
    op.drop_table('organizations')


