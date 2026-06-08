"""audit_events table

Append-only log of operator-initiated mutations (policy CRUD, alert
state changes, token rotations). The table is write-once at the
application layer; we still index `org_id`, `ts`, and `action` so the
listing endpoint can paginate cheaply.

Revision ID: 0005_audit_events
Revises: 0004_alert_state
Create Date: 2026-05-10 00:00:00
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = '0005_audit_events'
down_revision = '0004_alert_state'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'audit_events',
        sa.Column('id', sa.String(length=36), primary_key=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('ts', sa.DateTime(), nullable=False),
        sa.Column('actor', sa.String(length=64), nullable=False, server_default='org_token'),
        sa.Column('action', sa.String(length=64), nullable=False),
        sa.Column('target_type', sa.String(length=32), nullable=True),
        sa.Column('target_id', sa.String(length=64), nullable=True),
        sa.Column(
            'details',
            postgresql.JSONB(),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.create_index('ix_audit_events_org_id', 'audit_events', ['org_id'], unique=False)
    op.create_index('ix_audit_events_ts', 'audit_events', ['ts'], unique=False)
    op.create_index('ix_audit_events_action', 'audit_events', ['action'], unique=False)


def downgrade():
    op.drop_index('ix_audit_events_action', table_name='audit_events')
    op.drop_index('ix_audit_events_ts', table_name='audit_events')
    op.drop_index('ix_audit_events_org_id', table_name='audit_events')
    op.drop_table('audit_events')
