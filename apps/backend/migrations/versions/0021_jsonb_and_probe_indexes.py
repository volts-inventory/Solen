"""align probe/response JSON columns to JSONB and add supporting indexes

Two drift fixes (finding 13):

* `agent_probes.params/result` and `response_policies.action_params/
  params_from_payload` were created as generic `sa.JSON()` in migrations
  0014/0015, but the ORM declares them JSONB on Postgres (`JSONType` ->
  JSONB variant). This ALTERs them to JSONB so the live schema matches the
  models (the in-place edits to 0014/0015 only help fresh deploys; this
  migration fixes already-migrated databases).
* Adds indexes supporting `expire_overdue` (`status, expires_at`) and
  `list_for_agent` ordering (`agent_id, requested_at`).

All operations are Postgres-only and guarded with IF (NOT) EXISTS-style
create_index `if_not_exists`, so re-running against a DB that already got the
indexes from the edited 0014 is a no-op.

Revision ID: 0021_jsonb_and_probe_indexes
Revises: 0020_org_token_hash
Create Date: 2026-06-04 00:00:01
"""

from alembic import op
from sqlalchemy.dialects import postgresql


revision = '0021_jsonb_and_probe_indexes'
down_revision = '0020_org_token_hash'
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    if bind.dialect.name != 'postgresql':
        # The JSONB type and these indexes are Postgres-only; SQLite (tests)
        # builds its schema from the ORM metadata directly.
        return

    for table, col in (
        ('agent_probes', 'params'),
        ('agent_probes', 'result'),
        ('response_policies', 'action_params'),
        ('response_policies', 'params_from_payload'),
    ):
        op.execute(
            f'ALTER TABLE {table} ALTER COLUMN {col} '
            f'TYPE JSONB USING {col}::jsonb'
        )

    op.create_index(
        'ix_agent_probes_status_expires_at',
        'agent_probes',
        ['status', 'expires_at'],
        unique=False,
        if_not_exists=True,
    )
    op.create_index(
        'ix_agent_probes_agent_requested_at',
        'agent_probes',
        ['agent_id', 'requested_at'],
        unique=False,
        if_not_exists=True,
    )


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name != 'postgresql':
        return
    # NOTE: do NOT drop `ix_agent_probes_status_expires_at` /
    # `ix_agent_probes_agent_requested_at` here — those indexes are OWNED by
    # 0014. 0021's upgrade only re-asserts them with `if_not_exists=True` (a
    # no-op against a DB already migrated through 0014), so dropping them on a
    # 0021->0020 downgrade would wrongly remove schema that belongs to 0014.
    # Revert only what 0021 actually added: the JSONB type changes.
    for table, col in (
        ('agent_probes', 'params'),
        ('agent_probes', 'result'),
        ('response_policies', 'action_params'),
        ('response_policies', 'params_from_payload'),
    ):
        op.execute(
            f'ALTER TABLE {table} ALTER COLUMN {col} '
            f'TYPE JSON USING {col}::json'
        )


# Keep the unused import referenced for clarity of intent (JSONB is the target
# type these ALTERs migrate to).
_ = postgresql.JSONB
