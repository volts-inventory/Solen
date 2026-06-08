"""alert fingerprint + occurrence counter

Adds `fingerprint`, `occurrence_count`, and `last_seen_at` columns to
`alerts` so noisy detectors collapse onto a single row at ingest time
instead of paging the operator every tick.

The fingerprint is a coarser hash than `idempotency_key`: idempotency
key dedups exact resubmits, while fingerprint groups distinct events
that share the same `(agent_id, kind, severity, top-feature
signature)`. Recent rows whose triage state is `new` or `acked` are
extended; rows already triaged (`resolved`, `suppressed`) are
re-opened by creating a fresh alert.

Revision ID: 0011_alert_fingerprint
Revises: 0010_alert_suppression_rules
Create Date: 2026-05-13 00:00:01
"""

from alembic import op
import sqlalchemy as sa


revision = '0011_alert_fingerprint'
down_revision = '0010_alert_suppression_rules'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('alerts', sa.Column('fingerprint', sa.String(length=64), nullable=True))
    op.add_column(
        'alerts',
        sa.Column('occurrence_count', sa.Integer(), nullable=False, server_default='1'),
    )
    op.add_column('alerts', sa.Column('last_seen_at', sa.DateTime(), nullable=True))
    op.create_index(
        'ix_alerts_agent_fingerprint',
        'alerts',
        ['agent_id', 'fingerprint'],
        unique=False,
    )


def downgrade():
    op.drop_index('ix_alerts_agent_fingerprint', table_name='alerts')
    op.drop_column('alerts', 'last_seen_at')
    op.drop_column('alerts', 'occurrence_count')
    op.drop_column('alerts', 'fingerprint')
