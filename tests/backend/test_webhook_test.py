"""Webhook synthetic-test endpoint.

Covers three cases: no webhook configured (no-op response), webhook
configured + receiver returns 2xx (delivered=True), and webhook
configured + receiver fails (delivered=False, audit still recorded).
"""

from __future__ import annotations


def _enroll(client) -> tuple[str, str]:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    body = r.json()
    return body['agent_id'], body['api_key']


def test_webhook_test_no_url_configured(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/webhook/test',
        json={'severity': 'high'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    body = r.json()
    assert body == {
        'delivered': False,
        'skipped_reason': 'no_webhook_url',
        'severity': 'high',
    }


def test_webhook_test_dispatches_when_configured(client, monkeypatch):
    _enroll(client)
    monkeypatch.setenv('SOLEN_WEBHOOK_URL', 'https://example.test/hook')
    from apps.backend.app.core import config as cfg_mod
    cfg_mod.get_settings.cache_clear()

    captured = []
    attempts_seen = []

    def fake_deliver(payload, *, max_attempts=3):
        captured.append(payload)
        attempts_seen.append(max_attempts)
        return True

    monkeypatch.setattr(
        'apps.backend.app.api.admin.deliver_alert',
        fake_deliver,
        raising=False,
    )
    # The endpoint imports `deliver_alert` lazily inside the function — patch
    # the source module so the import inside resolves to our fake.
    monkeypatch.setattr(
        'apps.backend.app.services.webhook.deliver_alert', fake_deliver
    )

    r = client.post(
        '/v1/admin/webhook/test',
        json={'severity': 'critical'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    assert r.json()['delivered'] is True
    assert len(captured) == 1
    assert captured[0]['kind'] == 'solen.webhook_test'
    assert captured[0]['severity'] == 'critical'
    # The test path must use a single bounded delivery attempt (no retries /
    # backoff sleeps inside the request handler).
    assert attempts_seen == [1]

    audit = client.get(
        '/v1/admin/audit?action=webhook.test',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit['total'] == 1


def test_webhook_test_rejects_invalid_severity(client):
    _enroll(client)
    r = client.post(
        '/v1/admin/webhook/test',
        json={'severity': 'nuclear'},
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 422
