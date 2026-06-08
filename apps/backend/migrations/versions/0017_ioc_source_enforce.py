"""threat-indicator provenance + enforce gate

Adds two columns to `threat_indicators`:

* ``source`` — provenance ('operator' for hand-entered, 'feed:<name>' for
  imported intel) so a feed re-sync can replace only its own rows and
  operators can distinguish curated from third-party indicators.
* ``enforce`` — whether the indicator may drive synchronous exec prevention
  (the agent's fanotify guard), not just detection. Defaults to False so
  importing an external feed never auto-blocks execution until an operator
  deliberately promotes the indicator.

Revision ID: 0017_ioc_source_enforce
Revises: 0016_threat_indicators
Create Date: 2026-06-03 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0017_ioc_source_enforce'
down_revision = '0016_threat_indicators'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'threat_indicators',
        sa.Column('source', sa.String(length=64), nullable=False, server_default='operator'),
    )
    op.add_column(
        'threat_indicators',
        sa.Column('enforce', sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_index(
        'ix_threat_indicators_source', 'threat_indicators', ['source'], unique=False
    )


def downgrade():
    op.drop_index('ix_threat_indicators_source', table_name='threat_indicators')
    op.drop_column('threat_indicators', 'enforce')
    op.drop_column('threat_indicators', 'source')
