"""Tests for outbound webhook delivery on high-severity alerts."""

from __future__ import annotations

import hashlib
import hmac
import json

from apps.backend.app.services import webhook


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def _alert(idem: str, **kw) -> dict:
    base = {
        'idempotency_key': idem,
        'kind': 'inference',
        'severity': 'high',
        'label': 1,
        'proba': 0.9,
        'ts': 1715000000,
    }
    base.update(kw)
    return base


def test_should_dispatch_threshold():
    assert webhook.should_dispatch('high', 'high') is True
    assert webhook.should_dispatch('critical', 'high') is True
    assert webhook.should_dispatch('medium', 'high') is False
    assert webhook.should_dispatch('low', 'critical') is False


def test_no_dispatch_when_url_unset(client, monkeypatch):
    monkeypatch.delenv('SOLEN_WEBHOOK_URL', raising=False)
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()

    aid, key = _enroll(client)
    calls: list = []
    monkeypatch.setattr(webhook, 'deliver_alert', lambda payload: calls.append(payload) or True)
    r = client.post(
        '/v1/alerts/batch',
        json={'alerts': [_alert('a', severity='critical')]},
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r.status_code == 200
    assert calls == []


def test_high_severity_dispatched(client, monkeypatch):
    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'http://hook.example/test')
    monkeypatch.setenv('SOLEN_WEBHOOK_MIN_SEVERITY', 'high')
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()

    aid, key = _enroll(client)
    sent: list = []
    monkeypatch.setattr(webhook, 'deliver_alert', lambda payload: sent.append(payload) or True)

    r = client.post(
        '/v1/alerts/batch',
        json={
            'alerts': [
                _alert('a', severity='high'),
                _alert('b', severity='medium'),
                _alert('c', severity='critical'),
            ]
        },
        headers={'X-Agent-Id': aid, 'X-API-Key': key},
    )
    assert r.status_code == 200
    sent_keys = {p['idempotency_key'] for p in sent}
    assert sent_keys == {'a', 'c'}


def test_retry_succeeds_after_non_2xx_then_2xx(monkeypatch):
    """A non-2xx response retries; the next 2xx returns True. One sleep
    happens between the two attempts.
    """
    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'https://hook.example/test')
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()
    # This test exercises retry/backoff, not the SSRF destination guard, so
    # bypass the (DNS-resolving) destination check.
    monkeypatch.setattr(webhook, '_validate_destination', lambda url: None)

    class _Resp:
        def __init__(self, status):
            self.status = status

        def __enter__(self): return self
        def __exit__(self, *a): return False

    statuses = iter([500, 200])

    def _fake_urlopen(req, timeout):
        return _Resp(next(statuses))

    sleeps: list[float] = []
    monkeypatch.setattr('apps.backend.app.services.webhook.urlrequest.urlopen', _fake_urlopen)
    monkeypatch.setattr('apps.backend.app.services.webhook.time.sleep', lambda s: sleeps.append(s))

    assert webhook.deliver_alert({'idempotency_key': 'a', 'severity': 'high'}) is True
    # One retry boundary crossed -> exactly one sleep.
    assert sleeps == [0.5]


def test_always_fails_returns_false_with_no_trailing_sleep(monkeypatch):
    """When every attempt raises URLError we return False after 3 attempts and
    only sleep *between* attempts — never after the final one.
    """
    from urllib import error as urlerror

    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'https://hook.example/test')
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()
    monkeypatch.setattr(webhook, '_validate_destination', lambda url: None)

    attempts: list[int] = []

    def _fake_urlopen(req, timeout):
        attempts.append(1)
        raise urlerror.URLError('boom')

    sleeps: list[float] = []
    monkeypatch.setattr('apps.backend.app.services.webhook.urlrequest.urlopen', _fake_urlopen)
    monkeypatch.setattr('apps.backend.app.services.webhook.time.sleep', lambda s: sleeps.append(s))

    assert webhook.deliver_alert({'idempotency_key': 'a', 'severity': 'high'}) is False
    assert len(attempts) == 3          # three tries
    assert sleeps == [0.5, 1.0]        # sleeps only BETWEEN the 3 attempts, not after the last


def test_signature_format(monkeypatch):
    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'https://hook.example/test')
    monkeypatch.setenv('SOLEN_WEBHOOK_SECRET', 'shhh')
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()
    monkeypatch.setattr(webhook, '_validate_destination', lambda url: None)

    captured: dict = {}

    class _FakeResp:
        status = 200

        def __enter__(self): return self
        def __exit__(self, *a): return False

    def _fake_urlopen(req, timeout):
        captured['url'] = req.full_url
        captured['headers'] = dict(req.headers)
        captured['body'] = req.data
        return _FakeResp()

    monkeypatch.setattr('apps.backend.app.services.webhook.urlrequest.urlopen', _fake_urlopen)

    payload = {'idempotency_key': 'a', 'severity': 'high'}
    ok = webhook.deliver_alert(payload)
    assert ok is True
    body = json.dumps(payload, default=str, sort_keys=True).encode('utf-8')
    expected = hmac.new(b'shhh', body, hashlib.sha256).hexdigest()
    # Header keys are case-insensitive; urllib lowercases the first char.
    sig_header = next(v for k, v in captured['headers'].items() if k.lower() == 'x-solen-signature')
    assert sig_header == f'sha256={expected}'


def test_http_destination_is_rejected(monkeypatch):
    """A non-https webhook URL is refused (no plaintext delivery)."""
    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'http://hook.example/test')
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()

    called: list = []
    monkeypatch.setattr(
        'apps.backend.app.services.webhook.urlrequest.urlopen',
        lambda *a, **k: called.append(1),
    )
    assert webhook.deliver_alert({'idempotency_key': 'a', 'severity': 'high'}) is False
    assert called == []  # never attempted the request


def test_internal_destination_is_rejected(monkeypatch):
    """A webhook host resolving to a private/loopback/metadata address is
    refused before any connection (SSRF guard)."""
    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'https://internal.example/hook')
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()

    # Resolve the host to a metadata-service address.
    monkeypatch.setattr(
        'apps.backend.app.services.webhook.socket.getaddrinfo',
        lambda *a, **k: [(2, 1, 6, '', ('169.254.169.254', 443))],
    )
    called: list = []
    monkeypatch.setattr(
        'apps.backend.app.services.webhook.urlrequest.urlopen',
        lambda *a, **k: called.append(1),
    )
    assert webhook.deliver_alert({'idempotency_key': 'a', 'severity': 'high'}) is False
    assert called == []


def test_redirects_are_refused():
    """The installed opener raises on a 3xx rather than following it."""
    import io
    from urllib import error as urlerror
    from urllib import request as urlrequest

    handler = webhook._NoRedirectHandler()

    class _Req:
        full_url = 'https://hook.example/test'

    try:
        handler.redirect_request(
            _Req(), io.BytesIO(b''), 302, 'Found', {}, 'http://169.254.169.254/'
        )
        raise AssertionError('redirect was not refused')
    except urlerror.HTTPError:
        pass
    # The opener chain itself carries our no-redirect handler.
    assert any(isinstance(h, webhook._NoRedirectHandler) for h in webhook._OPENER.handlers)
    assert urlrequest  # imported for clarity
