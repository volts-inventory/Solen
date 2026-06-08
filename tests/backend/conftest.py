"""Backend test fixtures.

We point the backend at an in-memory SQLite DB so the test suite is
self-contained — no testcontainers, no docker. The Postgres-specific code
paths (alembic migrations, Postgres-only types) are not exercised here;
those will land in a follow-up integration suite.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from apps.backend.app.core.config import get_settings
from apps.backend.app.db import session as session_mod
from apps.backend.app.db.models import Base
from apps.backend.app.main import app


@pytest.fixture
def settings(monkeypatch):
    """Lower argon2 work factor so each test isn't a 100ms+ KDF."""
    get_settings.cache_clear()
    monkeypatch.setenv('SOLEN_API_KEY_HASH_TIME_COST', '1')
    monkeypatch.setenv('SOLEN_API_KEY_HASH_MEMORY_COST', '1024')
    monkeypatch.setenv('SOLEN_API_KEY_HASH_PARALLELISM', '1')
    monkeypatch.setenv('SOLEN_DEFAULT_ORG_TOKEN', 'test-org-token')
    monkeypatch.setenv('SOLEN_DEFAULT_ORG_NAME', 'Test Org')
    monkeypatch.setenv('DATABASE_URL', 'sqlite:///:memory:')
    yield get_settings()
    get_settings.cache_clear()


@pytest.fixture
def db_session(settings, monkeypatch):
    """Fresh in-memory SQLite per test, with the schema created.

    Uses StaticPool so every Session created via the FastAPI dependency
    shares the SAME underlying connection — without it each call would get
    a brand-new empty in-memory DB (SQLite's `:memory:` semantics).
    """
    engine = create_engine(
        'sqlite:///:memory:',
        connect_args={'check_same_thread': False},
        poolclass=StaticPool,
        future=True,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)

    # Replace the module-level engine + session factory.
    session_mod._engine = engine
    session_mod._SessionLocal = SessionLocal

    try:
        yield SessionLocal()
    finally:
        Base.metadata.drop_all(bind=engine)
        session_mod.reset_engine()


@pytest.fixture
def client(db_session):
    from apps.backend.app.core.middleware import reset_rate_limiter
    reset_rate_limiter()
    return TestClient(app)
