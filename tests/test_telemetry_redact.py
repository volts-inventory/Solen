"""Tests for nested-key PII redaction in the telemetry pipeline."""

from __future__ import annotations

from apps.agent.solen_agent.runtime.telemetry import TelemetryClient


def _client():
    cfg = {
        'telemetry_enabled': False,
        'telemetry_redact': 'user_email,api_key,token',
    }
    return TelemetryClient(cfg)


def test_top_level_keys_redacted():
    c = _client()
    rec = {'user_email': 'a@b.com', 'proba': 0.5}
    out = c._redact(rec)
    assert out['user_email'] == '[REDACTED]'
    assert out['proba'] == 0.5
    c.stop()


def test_nested_dict_keys_redacted():
    c = _client()
    rec = {
        'features': {'user_email': 'a@b.com', 'cpu': 12.3},
        'raw': {'creds': {'token': 'abc'}, 'note': 'ok'},
    }
    out = c._redact(rec)
    assert out['features']['user_email'] == '[REDACTED]'
    assert out['features']['cpu'] == 12.3
    assert out['raw']['creds']['token'] == '[REDACTED]'
    assert out['raw']['note'] == 'ok'
    c.stop()


def test_lists_traversed():
    c = _client()
    rec = {'explain': [{'token': 'x'}, {'name': 'y'}]}
    out = c._redact(rec)
    assert out['explain'][0]['token'] == '[REDACTED]'
    assert out['explain'][1]['name'] == 'y'
    c.stop()


def test_no_redact_keys_is_identity():
    cfg = {'telemetry_enabled': False, 'telemetry_redact': ''}
    c = TelemetryClient(cfg)
    rec = {'user_email': 'a@b.com'}
    assert c._redact(rec) == {'user_email': 'a@b.com'}
    c.stop()
