"""threat-intel IOC indicators

Adds the `threat_indicators` table backing the org-scoped IOC feed.
Operators import indicators (file hashes, domains, IPs) via the admin
API; agents poll the org's *active* set from `GET /v1/agents/{id}/iocs`
and cache it locally. The `(org_id, ioc_type, value)` unique constraint
makes the importer idempotent — re-importing the same indicator upserts
rather than duplicating.

Revision ID: 0016_threat_indicators
Revises: 0015_response_policies
Create Date: 2026-06-03 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0016_threat_indicators'
down_revision = '0015_response_policies'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'threat_indicators',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('ioc_type', sa.String(length=16), nullable=False),
        sa.Column('value', sa.String(length=512), nullable=False),
        sa.Column('severity', sa.String(length=16), nullable=False, server_default='high'),
        sa.Column('mitre', sa.String(length=32), nullable=True),
        sa.Column('description', sa.String(length=500), nullable=True),
        sa.Column('active', sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.UniqueConstraint(
            'org_id', 'ioc_type', 'value', name='uq_threat_indicators_org_type_value'
        ),
    )
    op.create_index('ix_threat_indicators_org_id', 'threat_indicators', ['org_id'], unique=False)
    op.create_index('ix_threat_indicators_value', 'threat_indicators', ['value'], unique=False)
    op.create_index('ix_threat_indicators_active', 'threat_indicators', ['active'], unique=False)


def downgrade():
    op.drop_index('ix_threat_indicators_active', table_name='threat_indicators')
    op.drop_index('ix_threat_indicators_value', table_name='threat_indicators')
    op.drop_index('ix_threat_indicators_org_id', table_name='threat_indicators')
    op.drop_table('threat_indicators')
