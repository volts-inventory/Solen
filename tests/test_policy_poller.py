"""Tests for the agent-side policy poller."""

from __future__ import annotations

import json
import os
from unittest.mock import MagicMock, patch

import pytest

from apps.agent.solen_agent.runtime import policy as policy_module


@pytest.fixture
def isolated_state(tmp_path, monkeypatch):
    """Point the agent's state dirs at a fresh tmp_path AND patch
    `os.path.expanduser` directly inside the policy module. The env-var
    approach alone is unreliable under pytest because other (unittest)
    tests in this suite globally patch `os.path.expanduser` and their
    `TemporaryDirectory` paths can be reused across runs."""
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setenv('USERPROFILE', str(tmp_path))
    monkeypatch.setenv('SOLEN_BACKEND_URL', 'http://b')
    monkeypatch.setattr(
        'apps.agent.solen_agent.runtime.policy.os.path.expanduser',
        lambda _: str(tmp_path),
    )
    monkeypatch.setattr(
        'apps.agent.solen_agent.runtime.enroll.os.path.expanduser',
        lambda _: str(tmp_path),
    )
    monkeypatch.setattr(
        'apps.agent.solen_agent.runtime.disk_queue.os.path.expanduser',
        lambda _: str(tmp_path),
    )
    yield tmp_path


def _ident():
    return {'agent_id': 'agent-uuid', 'api_key': 'k'}


def _resp(status, *, body=None, raw=None):
    """Fake streaming response. `body` is JSON-encoded for iter_content."""
    r = MagicMock()
    r.status_code = status
    r.headers = {}
    if raw is None:
        raw = json.dumps(body).encode('utf-8') if body is not None else b''
    r.iter_content = lambda chunk_size=65536: iter([raw] if raw else [])
    return r


def test_no_identity_returns_bootstrap(isolated_state):
    with patch.object(policy_module.enroll_module, 'load_identity', return_value=None):
        result = policy_module.fetch_policy()
    assert result == {'version': 'v0', 'rules': {}}


def test_200_response_caches_policy(isolated_state):
    resp = _resp(200, body={'version': 'v9', 'rules': {'mode': 'audit'}})
    with (
        patch.object(policy_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(policy_module.requests, 'get', return_value=resp) as fake_get,
    ):
        result = policy_module.fetch_policy()
        assert result == {'version': 'v9', 'rules': {'mode': 'audit'}}
        # Second call sends If-None-Match with the cached version.
        policy_module.fetch_policy()
        args, kwargs = fake_get.call_args_list[1]
        assert kwargs['headers'].get('If-None-Match') == '"v9"'


def test_304_returns_cached(isolated_state):
    # Seed cache.
    cache_path = policy_module._policy_path()
    with open(cache_path, 'w') as f:
        json.dump({'version': 'v3', 'rules': {'a': 1}}, f)
    resp = MagicMock()
    resp.status_code = 304
    with (
        patch.object(policy_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(policy_module.requests, 'get', return_value=resp),
    ):
        result = policy_module.fetch_policy()
    assert result == {'version': 'v3', 'rules': {'a': 1}}


def test_network_error_returns_cached(isolated_state):
    cache_path = policy_module._policy_path()
    with open(cache_path, 'w') as f:
        json.dump({'version': 'v3', 'rules': {}}, f)
    with (
        patch.object(policy_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(
            policy_module.requests,
            'get',
            side_effect=policy_module.requests.RequestException('boom'),
        ),
    ):
        result = policy_module.fetch_policy()
    assert result['version'] == 'v3'


def test_500_returns_cached(isolated_state):
    cache_path = policy_module._policy_path()
    with open(cache_path, 'w') as f:
        json.dump({'version': 'v3', 'rules': {}}, f)
    resp = MagicMock()
    resp.status_code = 500
    resp.text = 'boom'
    with (
        patch.object(policy_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(policy_module.requests, 'get', return_value=resp),
    ):
        result = policy_module.fetch_policy()
    assert result['version'] == 'v3'


def test_bootstrap_does_not_send_if_none_match(isolated_state):
    """A fresh agent must NOT short-circuit the policy fetch with
    If-None-Match=`v0` — that would prevent it from ever picking up an
    org policy literally versioned `v0`."""
    resp = _resp(200, body={'version': 'v0', 'rules': {'mode': 'enforce'}})
    with (
        patch.object(policy_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(policy_module.requests, 'get', return_value=resp) as fake_get,
    ):
        result = policy_module.fetch_policy()
    args, kwargs = fake_get.call_args
    assert 'If-None-Match' not in kwargs['headers']
    assert result == {'version': 'v0', 'rules': {'mode': 'enforce'}}


def test_cached_policy_persisted_atomically(isolated_state):
    """Cache writes go via `policy.json.tmp` + os.replace so a concurrent
    reader can never observe a half-written file."""
    resp = _resp(200, body={'version': 'v9', 'rules': {}})
    with (
        patch.object(policy_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(policy_module.requests, 'get', return_value=resp),
    ):
        policy_module.fetch_policy()
    with open(policy_module._policy_path()) as f:
        on_disk = json.load(f)
    assert on_disk == {'version': 'v9', 'rules': {}}
    # The .tmp staging file is renamed away — no leftover.
    assert not os.path.exists(policy_module._policy_path() + '.tmp')


def test_cache_file_chmod_600_on_posix(isolated_state):
    if os.name != 'posix':
        return
    resp = _resp(200, body={'version': 'v1', 'rules': {}})
    with (
        patch.object(policy_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(policy_module.requests, 'get', return_value=resp),
    ):
        policy_module.fetch_policy()
    mode = os.stat(policy_module._policy_path()).st_mode & 0o777
    assert mode == 0o600
