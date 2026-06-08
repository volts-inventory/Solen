"""hash org tokens at rest

Adds `organizations.org_token_hash` / `prev_org_token_hash` (keyed
HMAC-SHA256 hex digests) so org tokens are no longer compared as plaintext.
The `org_token` / `prev_org_token` plaintext columns are relaxed to nullable
and stop being read by auth: lookups resolve by the hash columns instead.

Backfill: for any existing row carrying a plaintext token we compute its hash
in application code on first authentication (`resolve_org_by_token` back-fills
`org_token_hash`), so this migration only needs to add the columns. Operators
who want an eager backfill can rotate each org's token once after upgrade.

NOTE: this migration cannot compute the HMAC itself (the pepper lives in app
config, not the DB), so it leaves `org_token_hash` NULL and relies on the
lazy app-side backfill / rotation. Existing tokens keep working via the
legacy plaintext fallback in `resolve_org_by_token` until then.

Revision ID: 0020_org_token_hash
Revises: 0019_model_active_index_and_timestamp_defaults
Create Date: 2026-06-04 00:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0020_org_token_hash'
down_revision = '0019_model_active_index_and_timestamp_defaults'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'organizations',
        sa.Column('org_token_hash', sa.String(length=64), nullable=True),
    )
    op.add_column(
        'organizations',
        sa.Column('prev_org_token_hash', sa.String(length=64), nullable=True),
    )
    op.create_index(
        'ix_organizations_org_token_hash',
        'organizations',
        ['org_token_hash'],
        unique=True,
    )
    op.create_index(
        'ix_organizations_prev_org_token_hash',
        'organizations',
        ['prev_org_token_hash'],
        unique=False,
    )
    # Relax the plaintext token to nullable — new rows store only the hash.
    op.alter_column(
        'organizations',
        'org_token',
        existing_type=sa.String(length=128),
        nullable=True,
    )


def downgrade():
    # Intentionally do NOT restore `org_token` to NOT NULL. Once this revision
    # is live the app writes only the hash (org_token stays NULL) for new orgs,
    # so re-applying the NOT NULL constraint would fail with a constraint
    # violation on those rows. Leaving it nullable is the least-surprising
    # correct downgrade: the legacy plaintext-token path tolerates NULLs, and
    # an operator who genuinely needs the old NOT NULL invariant must first
    # backfill `org_token` for every row.
    op.drop_index('ix_organizations_prev_org_token_hash', table_name='organizations')
    op.drop_index('ix_organizations_org_token_hash', table_name='organizations')
    op.drop_column('organizations', 'prev_org_token_hash')
    op.drop_column('organizations', 'org_token_hash')
