"""Tests for the backend IOC-feed sync (runtime/ioc_sync.py).

A 200 writes `~/.solen/iocs.json` in the exact shape `collect.ioc.load_iocs`
reads; the cached ETag rides in a subsequent `If-None-Match`; a 304 is a no-op;
no backend / no identity is a clean no-op. Paths are pointed at a tmp dir like
the policy-poller tests.
"""

from __future__ import annotations

import json as _json
from unittest.mock import MagicMock, patch

import pytest

from apps.agent.solen_agent.collect import ioc as ioc_collect
from apps.agent.solen_agent.runtime import ioc_sync as ioc_sync_module
from apps.agent.solen_agent.runtime import log as log_mod


@pytest.fixture
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setenv('USERPROFILE', str(tmp_path))
    # https so the happy-path tests clear the cleartext-credential guard; the
    # insecure-http refusal is covered by its own test below.
    monkeypatch.setenv('SOLEN_BACKEND_URL', 'https://b')
    for mod in ('ioc_sync', 'enroll', 'paths', 'log'):
        monkeypatch.setattr(
            f'apps.agent.solen_agent.runtime.{mod}.os.path.expanduser',
            lambda _: str(tmp_path),
        )
    monkeypatch.setattr(
        'apps.agent.solen_agent.collect.ioc.solen_home',
        lambda: str(tmp_path / '.solen'),
    )
    (tmp_path / '.solen').mkdir(exist_ok=True)
    # Reset the global logger singleton so a success-path `log_event` here
    # rebuilds the handler against the tmp HOME and is torn down with it,
    # rather than leaving a dangling file handle that breaks later tests.
    log_mod._logger = None
    yield tmp_path
    if log_mod._logger is not None:
        for h in list(log_mod._logger.handlers):
            try:
                h.close()
            except Exception:
                pass
            log_mod._logger.removeHandler(h)
        log_mod._logger = None


def _ident():
    return {'agent_id': 'agent-uuid', 'api_key': 'k'}


def _resp(status, *, body=None, headers=None, raw=None):
    """Build a fake streaming response. `body` is JSON-encoded for iter_content;
    `raw` overrides with literal bytes (e.g. to test oversized/malformed)."""
    r = MagicMock()
    r.status_code = status
    r.headers = headers or {}
    if raw is None:
        raw = _json.dumps(body).encode('utf-8') if body is not None else b''
    # iter_content yields the body in one chunk.
    r.iter_content = lambda chunk_size=65536: iter([raw] if raw else [])
    return r


_FEED = {
    'sha256': ['ABCDEF0123'],
    'ips': ['203.0.113.5'],
    'domains': ['evil.example'],
    'meta': {'203.0.113.5': {'severity': 'critical'}},
}


def test_no_identity_is_noop(isolated_state):
    with patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=None):
        assert ioc_sync_module.sync_iocs() is False


def test_no_backend_is_noop(isolated_state, monkeypatch):
    monkeypatch.delenv('SOLEN_BACKEND_URL', raising=False)
    with patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()):
        assert ioc_sync_module.sync_iocs() is False


def test_cleartext_http_backend_refused_no_request(isolated_state, monkeypatch):
    # Round 2 finding 4: the agent API key must never ship over cleartext http
    # to a non-loopback backend. sync_iocs must refuse BEFORE issuing the
    # request (so the key isn't attached/sent at all).
    monkeypatch.setenv('SOLEN_BACKEND_URL', 'http://remote.example')
    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(ioc_sync_module.requests, 'get') as fake_get,
    ):
        assert ioc_sync_module.sync_iocs() is False
        fake_get.assert_not_called()


def test_loopback_http_backend_allowed(isolated_state, monkeypatch):
    # A local backend over plain http is exempt (not on the wire).
    monkeypatch.setenv('SOLEN_BACKEND_URL', 'http://127.0.0.1:8000')
    resp = _resp(200, body=_FEED, headers={'ETag': '"v"'})
    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(ioc_sync_module.requests, 'get', return_value=resp) as fake_get,
    ):
        assert ioc_sync_module.sync_iocs() is True
        fake_get.assert_called_once()


def test_200_writes_iocs_in_load_iocs_shape(isolated_state):
    resp = _resp(200, body=_FEED, headers={'ETag': '"feed-v1"'})
    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(ioc_sync_module.requests, 'get', return_value=resp),
    ):
        changed = ioc_sync_module.sync_iocs()
    assert changed is True

    # The file is exactly what load_iocs() reads, normalized as expected.
    loaded = ioc_collect.load_iocs()
    assert 'abcdef0123' in loaded['sha256']
    assert '203.0.113.5' in loaded['ips']
    assert 'evil.example' in loaded['domains']
    assert loaded['meta']['203.0.113.5']['severity'] == 'critical'


def test_subsequent_304_is_noop_and_sends_if_none_match(isolated_state):
    resp200 = _resp(200, body=_FEED, headers={'ETag': '"feed-v1"'})
    resp304 = _resp(304, headers={})

    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(
            ioc_sync_module.requests, 'get', side_effect=[resp200, resp304]
        ) as fake_get,
    ):
        assert ioc_sync_module.sync_iocs() is True
        assert ioc_sync_module.sync_iocs() is False  # 304 no-op
        # Second call carried the cached ETag.
        _args, kwargs = fake_get.call_args_list[1]
        assert kwargs['headers'].get('If-None-Match') == '"feed-v1"'


def test_network_error_is_swallowed(isolated_state):
    import requests

    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(
            ioc_sync_module.requests, 'get', side_effect=requests.RequestException('down')
        ),
    ):
        assert ioc_sync_module.sync_iocs() is False


def test_bad_shape_is_noop(isolated_state):
    resp = _resp(200, body=['not', 'a', 'dict'], headers={})
    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(ioc_sync_module.requests, 'get', return_value=resp),
    ):
        assert ioc_sync_module.sync_iocs() is False


def test_oversized_response_refused(isolated_state, monkeypatch):
    """Finding 9: a body exceeding the cap is refused, not buffered/installed."""
    monkeypatch.setattr(ioc_sync_module, '_MAX_RESPONSE_BYTES', 64)
    big = _resp(200, raw=b'x' * 4096, headers={})
    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(ioc_sync_module.requests, 'get', return_value=big),
    ):
        assert ioc_sync_module.sync_iocs() is False


def test_too_many_indicators_refused(isolated_state, monkeypatch):
    """Finding 9: per-list element ceiling rejects a pathological feed."""
    monkeypatch.setattr(ioc_sync_module, '_MAX_INDICATORS_PER_LIST', 3)
    resp = _resp(200, body={'sha256': ['a', 'b', 'c', 'd']}, headers={})
    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(ioc_sync_module.requests, 'get', return_value=resp),
    ):
        assert ioc_sync_module.sync_iocs() is False


def test_enforce_sha256_over_ceiling_refused(isolated_state, monkeypatch):
    """The operator-promoted enforce.sha256 subset drives synchronous exec
    BLOCKING (fanotify hot path), so it must obey the same per-list ceiling as
    the detection lists — an oversized enforce list must be refused."""
    monkeypatch.setattr(ioc_sync_module, '_MAX_INDICATORS_PER_LIST', 3)
    resp = _resp(200, body={'enforce': {'sha256': ['a', 'b', 'c', 'd']}}, headers={})
    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(ioc_sync_module.requests, 'get', return_value=resp),
    ):
        assert ioc_sync_module.sync_iocs() is False


def test_validate_feed_shape_enforce_bounds():
    v = ioc_sync_module._validate_feed_shape
    # No enforce → fine.
    assert v({'sha256': ['a']}) is True
    # Well-formed enforce within ceiling → fine.
    assert v({'enforce': {'sha256': ['a', 'b']}}) is True
    # enforce not a dict → rejected.
    assert v({'enforce': ['a']}) is False
    # enforce.sha256 not a list → rejected.
    assert v({'enforce': {'sha256': 'aaaa'}}) is False
    # enforce.sha256 over the ceiling → rejected.
    over = ['x'] * (ioc_sync_module._MAX_INDICATORS_PER_LIST + 1)
    assert v({'enforce': {'sha256': over}}) is False
    # enforce present but no sha256 key → fine.
    assert v({'enforce': {}}) is True


def test_advertised_checksum_mismatch_refused(isolated_state):
    """Finding 9: a served X-Content-SHA256 that doesn't match the bytes is
    refused before install."""
    resp = _resp(
        200, body=_FEED, headers={'X-Content-SHA256': 'deadbeef', 'ETag': '"v"'}
    )
    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(ioc_sync_module.requests, 'get', return_value=resp),
    ):
        assert ioc_sync_module.sync_iocs() is False


def test_advertised_checksum_match_installs(isolated_state):
    """A correct advertised checksum passes verification and installs."""
    import hashlib
    raw = _json.dumps(_FEED).encode('utf-8')
    digest = hashlib.sha256(raw).hexdigest()
    resp = _resp(200, raw=raw, headers={'X-Content-SHA256': digest, 'ETag': '"v"'})
    with (
        patch.object(ioc_sync_module.enroll_module, 'load_identity', return_value=_ident()),
        patch.object(ioc_sync_module.requests, 'get', return_value=resp),
    ):
        assert ioc_sync_module.sync_iocs() is True
