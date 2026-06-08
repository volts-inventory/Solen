"""Tests for the Slack-format webhook payload option."""

from __future__ import annotations

import json

from apps.backend.app.services import webhook


def test_slack_format_wraps_payload_in_blocks():
    payload = {
        'severity': 'high',
        'kind': 'drift_alert',
        'agent_id': 'abcdef01-1111-2222-3333-444444444444',
        'proba': 0.873,
        'ts': 1715000000,
        'received_at': '2026-05-12T10:00:00',
    }
    out = webhook.format_slack_payload(payload)

    assert 'text' in out
    assert 'drift_alert' in out['text']
    assert out['blocks'][0]['type'] == 'section'
    field_texts = [f['text'] for f in out['blocks'][1]['fields']]
    assert any('abcdef01' in t for t in field_texts)
    assert any('0.873' in t for t in field_texts)


def test_slack_handles_missing_optionals():
    out = webhook.format_slack_payload({'severity': 'critical'})
    assert out['text'].startswith('[CRITICAL]')


def test_slack_mode_skips_signature(monkeypatch):
    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'https://hook.example/test')
    monkeypatch.setenv('SOLEN_WEBHOOK_SECRET', 'shhh')
    monkeypatch.setenv('SOLEN_WEBHOOK_FORMAT', 'slack')
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()
    monkeypatch.setattr(webhook, '_validate_destination', lambda url: None)

    captured: dict = {}

    class _FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _fake_urlopen(req, timeout):
        captured['headers'] = dict(req.headers)
        captured['body'] = req.data
        return _FakeResp()

    monkeypatch.setattr(
        'apps.backend.app.services.webhook.urlrequest.urlopen', _fake_urlopen
    )

    assert webhook.deliver_alert({'severity': 'high', 'kind': 'k'}) is True
    keys = {k.lower() for k in captured['headers']}
    assert 'x-solen-signature' not in keys
    body = json.loads(captured['body'])
    assert 'blocks' in body
    assert body['blocks'][0]['type'] == 'section'

    get_settings.cache_clear()


def test_solen_format_default_still_emits_signature(monkeypatch):
    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'https://hook.example/test')
    monkeypatch.setenv('SOLEN_WEBHOOK_SECRET', 'shhh')
    monkeypatch.delenv('SOLEN_WEBHOOK_FORMAT', raising=False)
    from apps.backend.app.core.config import get_settings
    get_settings.cache_clear()
    monkeypatch.setattr(webhook, '_validate_destination', lambda url: None)

    captured: dict = {}

    class _FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def _fake_urlopen(req, timeout):
        captured['headers'] = dict(req.headers)
        return _FakeResp()

    monkeypatch.setattr(
        'apps.backend.app.services.webhook.urlrequest.urlopen', _fake_urlopen
    )

    assert webhook.deliver_alert({'severity': 'high'}) is True
    keys = {k.lower() for k in captured['headers']}
    assert 'x-solen-signature' in keys

    get_settings.cache_clear()
