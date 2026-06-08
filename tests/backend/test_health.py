"""Liveness vs readiness probe behavior."""

from __future__ import annotations


def test_healthz_returns_ok_without_db(client):
    """Liveness probe must succeed even when the DB pool is not configured."""
    r = client.get('/healthz')
    assert r.status_code == 200
    assert r.json() == {'status': 'ok'}


def test_health_legacy_alias_returns_ok(client):
    r = client.get('/health')
    assert r.status_code == 200
    assert r.json() == {'status': 'ok'}


def test_readyz_returns_ready_when_db_works(client):
    r = client.get('/readyz')
    assert r.status_code == 200
    assert r.json() == {'status': 'ready'}


def test_readyz_db_error_does_not_leak_exception_text(client):
    """On a DB failure /readyz must return only a static opaque reason — never
    the exception text, which can carry the DSN / host."""
    from apps.backend.app.db.session import get_db
    from apps.backend.app.main import app

    secret = 'postgresql://user:pw@secret-host:5432/db'

    class _BoomDB:
        def execute(self, *a, **k):
            raise RuntimeError(f'could not connect to {secret}')

    def _boom_db():
        yield _BoomDB()

    app.dependency_overrides[get_db] = _boom_db
    try:
        r = client.get('/readyz')
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert r.status_code == 503
    body = r.json()
    assert body == {'status': 'degraded', 'reason': 'db_error'}
    assert secret not in r.text
    assert 'error' not in body


def test_root_returns_service_name(client):
    r = client.get('/')
    payload = r.json()
    assert r.status_code == 200
    assert payload['name'] == 'solen-backend'
    assert isinstance(payload['ts'], int)
