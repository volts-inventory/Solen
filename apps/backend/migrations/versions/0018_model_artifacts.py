"""model registry for retrained detector artifacts

Adds `model_artifacts`: versioned detector-model artifacts produced by
on-backend semi-supervised retraining. A retrain stores a `candidate`; an
operator must `promote` it to `active` before the agent updater serves it
(at most one `active` per org). `content` is the full model JSON the agent
downloads; `sha256` is its canonical checksum (verified by the updater,
returned as the agent endpoint's ETag).

Revision ID: 0018_model_artifacts
Revises: 0017_ioc_source_enforce
Create Date: 2026-06-03 00:00:00
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = '0018_model_artifacts'
down_revision = '0017_ioc_source_enforce'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'model_artifacts',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('org_id', sa.Integer(), sa.ForeignKey('organizations.id'), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False, server_default='candidate'),
        sa.Column('content', postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column('sha256', sa.String(length=64), nullable=False),
        sa.Column('metrics', postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column('n_samples', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('n_positive', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('n_negative', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('notes', sa.String(length=500), nullable=True),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('promoted_at', sa.DateTime(), nullable=True),
    )
    op.create_index('ix_model_artifacts_org_id', 'model_artifacts', ['org_id'])
    op.create_index('ix_model_artifacts_status', 'model_artifacts', ['status'])
    op.create_index('ix_model_artifacts_sha256', 'model_artifacts', ['sha256'])
    op.create_index('ix_model_artifacts_created_at', 'model_artifacts', ['created_at'])


def downgrade():
    op.drop_index('ix_model_artifacts_created_at', table_name='model_artifacts')
    op.drop_index('ix_model_artifacts_sha256', table_name='model_artifacts')
    op.drop_index('ix_model_artifacts_status', table_name='model_artifacts')
    op.drop_index('ix_model_artifacts_org_id', table_name='model_artifacts')
    op.drop_table('model_artifacts')
