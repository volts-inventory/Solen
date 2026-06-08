"""Alembic chain + ORM/migration drift guards.

The test suite builds its schema from the ORM (`Base.metadata`), not the
migrations, so these checks pin the invariants that keep the ORM-built (SQLite)
and migration-built (Postgres) schemas in agreement.
"""

from __future__ import annotations

import os

from alembic.config import Config
from alembic.script import ScriptDirectory

_BACKEND = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    'apps',
    'backend',
)


def _script_dir() -> ScriptDirectory:
    cfg = Config(os.path.join(_BACKEND, 'alembic.ini'))
    cfg.set_main_option('script_location', os.path.join(_BACKEND, 'migrations'))
    return ScriptDirectory.from_config(cfg)


def test_single_linear_alembic_head():
    """The migration chain stays a single linear head (no branch/merge)."""
    sd = _script_dir()
    heads = sd.get_heads()
    assert len(heads) == 1, f'expected one head, got {heads}'
    assert heads[0] == '0025_saved_view_created_at_default'


def test_fingerprint_has_no_standalone_index():
    """Finding 3: the `alerts.fingerprint` ORM column carries no standalone
    index — no migration ever created `ix_alerts_fingerprint`; the composite
    `ix_alerts_agent_fingerprint_received` (0019) covers every access path."""
    from apps.backend.app.db.models import Alert

    index_names = {ix.name for ix in Alert.__table__.indexes}
    assert 'ix_alerts_fingerprint' not in index_names
    # The fingerprint column itself isn't flagged for a per-column index.
    assert Alert.__table__.c.fingerprint.index in (None, False)


def test_0021_downgrade_does_not_drop_0014_indexes():
    """Finding 10: 0021's downgrade reverts only its own JSONB changes; it must
    NOT drop the two probe indexes owned by 0014."""
    import importlib.util

    path = os.path.join(
        _BACKEND, 'migrations', 'versions', '0021_jsonb_and_probe_indexes.py'
    )
    spec = importlib.util.spec_from_file_location('mig0021', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    import inspect

    src = inspect.getsource(mod.downgrade)
    # No drop_index for the 0014-owned probe indexes (the names appear only in
    # the explanatory comment, never in an op.drop_index call).
    assert 'drop_index' not in src
    # It still reverts the JSONB type changes it introduced.
    assert 'JSON' in src


def test_orm_server_defaults_mirror_migrations():
    """Finding 5: representative NOT NULL columns carry the same DB-level
    server_default the migrations set, so ORM- and migration-built schemas
    agree at the default level."""
    from apps.backend.app.db.models import (
        Alert,
        AlertSuppressionRule,
        ModelArtifact,
        Organization,
        Policy,
        ResponsePolicy,
        ThreatIndicator,
    )

    # Timestamp defaults (0019).
    assert 'timezone' in str(Organization.__table__.c.created_at.server_default.arg)
    assert 'timezone' in str(Alert.__table__.c.received_at.server_default.arg)
    # Scalar/bool/int defaults.
    assert Alert.__table__.c.severity.server_default.arg == 'info'
    assert Alert.__table__.c.state.server_default.arg == 'new'
    assert Alert.__table__.c.occurrence_count.server_default.arg == '1'
    assert ThreatIndicator.__table__.c.source.server_default.arg == 'operator'
    assert ModelArtifact.__table__.c.status.server_default.arg == 'candidate'
    assert ResponsePolicy.__table__.c.rate_limit_per_hour.server_default.arg == '10'
    assert ResponsePolicy.__table__.c.ttl_secs.server_default.arg == '300'
    assert AlertSuppressionRule.__table__.c.target_state.server_default.arg == 'suppressed'
    # Booleans render as text('false'/'true').
    assert 'false' in str(Policy.__table__.c.active.server_default.arg).lower()
    assert 'false' in str(ResponsePolicy.__table__.c.enabled.server_default.arg).lower()
    assert 'true' in str(ResponsePolicy.__table__.c.dry_run.server_default.arg).lower()
