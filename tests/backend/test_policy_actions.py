"""Tests for the policy deactivate endpoint."""

from __future__ import annotations


def _create_policy(client, version: str = 'v1', active: bool = True) -> int:
    r = client.post(
        '/v1/policies',
        json={'version': version, 'rules': {}, 'active': active},
        headers={'X-Org-Token': 'test-org-token'},
    )
    return r.json()['id']


def test_deactivate_via_api(client):
    # seed default org
    client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    pid = _create_policy(client, 'v1', active=True)

    r = client.post(
        f'/v1/policies/{pid}/deactivate',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    assert r.json()['active'] is False


def test_deactivate_idempotent_on_draft(client):
    client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    pid = _create_policy(client, 'v1', active=False)

    r = client.post(
        f'/v1/policies/{pid}/deactivate',
        headers={'X-Org-Token': 'test-org-token'},
    )
    assert r.status_code == 200
    assert r.json()['active'] is False


def test_deactivate_audits_only_when_active(client):
    client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'h1', 'os': 'linux'},
    )
    pid = _create_policy(client, 'v1', active=True)

    client.post(
        f'/v1/policies/{pid}/deactivate',
        headers={'X-Org-Token': 'test-org-token'},
    )
    audit_first = client.get(
        '/v1/admin/audit?action=policy.deactivate',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit_first['total'] == 1

    # Second call: already inactive, no new audit row.
    client.post(
        f'/v1/policies/{pid}/deactivate',
        headers={'X-Org-Token': 'test-org-token'},
    )
    audit_second = client.get(
        '/v1/admin/audit?action=policy.deactivate',
        headers={'X-Org-Token': 'test-org-token'},
    ).json()
    assert audit_second['total'] == 1
