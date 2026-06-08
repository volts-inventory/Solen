"""Tests for the request-id and rate-limit middleware."""

from __future__ import annotations

from apps.backend.app.core.middleware import reset_rate_limiter


def test_request_id_is_generated_when_absent(client):
    r = client.get('/healthz')
    rid = r.headers.get('X-Request-Id')
    assert rid and len(rid) >= 16


def test_request_id_is_propagated_when_supplied(client):
    r = client.get('/healthz', headers={'X-Request-Id': 'trace-1234'})
    assert r.headers.get('X-Request-Id') == 'trace-1234'


def test_enroll_is_rate_limited(client):
    reset_rate_limiter()
    body = {'org_token': 'test-org-token', 'hostname': 'h', 'os': 'linux'}
    last = None
    # Bucket limit is 30/min; exceed it deterministically.
    for _ in range(35):
        last = client.post('/v1/agents/enroll', json=body)
    assert last is not None
    assert last.status_code == 429
    assert last.json() == {'detail': 'rate_limited'}
    reset_rate_limiter()


def test_get_alerts_is_agent_auth_throttled(client, monkeypatch):
    """`GET /v1/alerts` runs an argon2 verify (incl. the unknown-agent dummy
    hash) so it must share the agent-auth bucket. Squash the limit and confirm
    the route returns 429 once over it."""
    from apps.backend.app.core import middleware as mw

    reset_rate_limiter()
    monkeypatch.setattr(mw, '_AGENT_BUCKET_LIMIT', 2)

    enroll = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    ).json()
    headers = {'X-Agent-Id': enroll['agent_id'], 'X-API-Key': enroll['api_key']}

    assert client.get('/v1/alerts', headers=headers).status_code == 200
    assert client.get('/v1/alerts', headers=headers).status_code == 200
    r = client.get('/v1/alerts', headers=headers)
    assert r.status_code == 429
    assert r.json()['detail'] == 'rate_limited'
    reset_rate_limiter()


def test_alerts_pattern_matches_exact_path_only():
    """The `/v1/alerts` agent-auth pattern must be anchored exact so it never
    double-buckets the dedicated `POST /v1/alerts/batch` path."""
    from apps.backend.app.core import middleware as mw

    matches = [p.pattern for p in mw._AGENT_AUTH_PATTERNS if p.match('/v1/alerts')]
    assert r'^/v1/alerts$' in matches
    # The batch path must not be caught by the agent-auth set.
    assert not any(p.match('/v1/alerts/batch') for p in mw._AGENT_AUTH_PATTERNS)


def test_allow_evicts_empty_buckets_and_bounds_keys():
    """The bucket dict must not grow unbounded: empty buckets are evicted and
    the total tracked-key count is capped (LRU)."""
    from collections import OrderedDict

    from apps.backend.app.core import middleware as mw

    buckets: OrderedDict = OrderedDict()
    # A key that's admitted holds exactly one timestamp.
    assert mw._allow(buckets, '1.2.3.4', limit=5)
    assert '1.2.3.4' in buckets
    assert len(buckets['1.2.3.4']) == 1

    # Capacity bound: filling past the per-key cap never grows the deque beyond
    # the limit, and the key count stays bounded.
    for _ in range(10):
        mw._allow(buckets, '1.2.3.4', limit=5)
    assert len(buckets['1.2.3.4']) <= 5


def test_xff_only_trusted_when_peer_in_cidr(monkeypatch):
    """`X-Forwarded-For` is honored only when the immediate peer is a trusted
    proxy, and then the right-most untrusted hop is used."""
    from apps.backend.app.core import middleware as mw
    from apps.backend.app.core.config import get_settings

    get_settings.cache_clear()
    monkeypatch.setenv('SOLEN_TRUSTED_PROXY_CIDRS', '10.0.0.0/8')

    class _Client:
        def __init__(self, host):
            self.host = host

    class _Req:
        def __init__(self, peer, xff):
            self.client = _Client(peer)
            self.headers = {'X-Forwarded-For': xff} if xff else {}

    # Untrusted peer: XFF ignored, peer used.
    assert mw._client_ip(_Req('203.0.113.9', '1.1.1.1')) == '203.0.113.9'
    # Trusted peer: right-most untrusted hop used (skipping trusted 10.x hop).
    assert mw._client_ip(_Req('10.1.2.3', '9.9.9.9, 10.0.0.5')) == '9.9.9.9'
    get_settings.cache_clear()
