"""Tests for the `backend` telemetry exporter and durable disk queue.

These tests stub out `requests.post` and the saved-identity loader so
they run hermetically with no network, no backend, and no file under
`~/.solen/`.
"""

from __future__ import annotations

import os
import time
from unittest.mock import MagicMock, patch

import pytest

from apps.agent.solen_agent.runtime import telemetry


@pytest.fixture
def isolated_state(tmp_path, monkeypatch):
    """Point the agent's state dirs at a tmp directory.

    Patches `expanduser` in every relevant module — env-var monkeypatch
    alone is unreliable here because other (unittest-style) tests in
    this suite globally patch `os.path.expanduser` and we'd otherwise
    pick up a stale TemporaryDirectory path."""
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setenv('USERPROFILE', str(tmp_path))
    monkeypatch.setattr(
        'apps.agent.solen_agent.runtime.disk_queue.os.path.expanduser',
        lambda _: str(tmp_path),
    )
    monkeypatch.setattr(
        'apps.agent.solen_agent.runtime.enroll.os.path.expanduser',
        lambda _: str(tmp_path),
    )
    monkeypatch.setattr(
        'apps.agent.solen_agent.runtime.telemetry.os.path.expanduser',
        lambda _: str(tmp_path),
    )
    yield tmp_path


@pytest.fixture
def fake_identity():
    return {'agent_id': 'agent-uuid-1', 'api_key': 'plain-text-key'}


def _wait_until(predicate, timeout=2.0, interval=0.02):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def test_backend_exporter_posts_to_alerts_batch_with_headers(isolated_state, fake_identity):
    cfg = {
        'telemetry_enabled': True,
        'telemetry_exporter': 'backend',
        'telemetry_batch_size': 1,
        'telemetry_flush_secs': 1,
    }
    posts: list[tuple[str, dict, dict]] = []

    def fake_post(url, json=None, headers=None, timeout=None):
        posts.append((url, headers, json))
        m = MagicMock()
        m.status_code = 200
        return m

    with (
        patch.object(telemetry.requests, 'post', side_effect=fake_post),
        patch.object(telemetry.enroll_module, 'load_identity', return_value=fake_identity),
        # https so the API key may ride the request (Finding 8: the key is
        # never attached to a non-TLS, non-loopback backend).
        patch.dict(os.environ, {'SOLEN_BACKEND_URL': 'https://b'}),
    ):
        client = telemetry.TelemetryClient(cfg)
        client.submit({'event': 'inference', 'proba': 0.9, 'label': 1, 'features': {'x': 1}})
        assert _wait_until(lambda: len(posts) >= 1)
        client.stop()

    url, headers, body = posts[0]
    assert url == 'https://b/v1/alerts/batch'
    assert headers['X-Agent-Id'] == fake_identity['agent_id']
    assert headers['X-API-Key'] == fake_identity['api_key']
    assert isinstance(body['alerts'], list) and len(body['alerts']) == 1
    a0 = body['alerts'][0]
    assert a0['kind'] == 'inference'
    assert a0['idempotency_key']  # non-empty
    assert a0['raw']['proba'] == 0.9


def test_backend_exporter_idempotency_key_is_stable(isolated_state, fake_identity):
    rec = {'event': 'inference', 'proba': 0.5, 'label': 0, 'ts': 1715000000}
    k1 = telemetry._idempotency_key(fake_identity['agent_id'], rec)
    k2 = telemetry._idempotency_key(fake_identity['agent_id'], rec)
    assert k1 == k2 and len(k1) == 32

    # Different agent_id → different key.
    k3 = telemetry._idempotency_key('other-agent', rec)
    assert k3 != k1


def test_backend_exporter_refuses_plaintext_remote_and_withholds_key(
    isolated_state, fake_identity
):
    """Finding 8: a non-loopback http:// backend is refused and the API key is
    never sent in cleartext."""
    cfg = {
        'telemetry_enabled': True,
        'telemetry_exporter': 'backend',
        'telemetry_batch_size': 1,
        'telemetry_flush_secs': 1,
    }
    posted = {'count': 0}

    def fake_post(*a, **k):
        posted['count'] += 1
        m = MagicMock()
        m.status_code = 200
        return m

    with (
        patch.object(telemetry.requests, 'post', side_effect=fake_post),
        patch.object(
            telemetry.enroll_module, 'load_identity', return_value=fake_identity
        ),
        patch.dict(os.environ, {'SOLEN_BACKEND_URL': 'http://remote-host'}),
    ):
        client = telemetry.TelemetryClient(cfg)
        ok = client._export_backend([{'event': 'inference'}])
        client.stop()

    assert ok is False
    assert posted['count'] == 0  # request never made → key never on the wire


def test_backend_exporter_no_identity_returns_failure(isolated_state):
    cfg = {
        'telemetry_enabled': True,
        'telemetry_exporter': 'backend',
        'telemetry_batch_size': 1,
        'telemetry_flush_secs': 1,
    }
    with patch.object(telemetry.enroll_module, 'load_identity', return_value=None):
        client = telemetry.TelemetryClient(cfg)
        ok = client._export_backend([{'event': 'inference'}])
        assert ok is False
        client.stop()


def test_disk_queue_persists_overflow_records(isolated_state, tmp_path, monkeypatch):
    """Backpressure with the disk queue enabled should persist instead of drop."""
    cfg = {
        'telemetry_enabled': False,  # don't start the worker thread
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 10,
    }
    # Force the in-memory queue to be tiny and fill it without a worker
    # draining; the disk queue should soak up the rest.
    client = telemetry.TelemetryClient(cfg)
    client.enabled = True  # accept submits without spinning the thread
    client._q.maxsize = 2  # type: ignore[attr-defined]

    for i in range(5):
        client.submit({'event': 'inference', 'i': i})

    assert client._disk is not None
    # 2 went into memory, 3 hit the disk queue.
    assert client._disk.count() == 3
    client.stop()


def test_disk_queue_max_evicts_oldest(isolated_state):
    cfg = {
        'telemetry_enabled': False,
        'telemetry_disk_queue_enabled': True,
        'telemetry_disk_queue_max': 3,
    }
    client = telemetry.TelemetryClient(cfg)
    assert client._disk is not None
    # Persist directly via the eviction path so we don't need to wedge
    # the in-memory queue into a tiny size.
    for i in range(10):
        client._persist_with_eviction({'event': 'inference', 'i': i})
    assert client._disk.count() <= cfg['telemetry_disk_queue_max']
    rows = client._disk.peek(3)
    indices = [r[1]['i'] for r in rows]
    # Newest items survive eviction; oldest are dropped.
    assert max(indices) == 9
    client.stop()
