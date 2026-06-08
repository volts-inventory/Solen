import json
import os
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch

from apps.agent.solen_agent import config as cfg


def write_config(temp_home, data):
    solen_dir = os.path.join(temp_home, '.solen')
    os.makedirs(solen_dir, exist_ok=True)
    path = os.path.join(solen_dir, 'config.json')
    with open(path, 'w') as f:
        json.dump(data, f)
    return path


class TestConfigPrecedence(unittest.TestCase):
    # Env keys these tests may set; popped in tearDown so they don't leak into
    # later tests / selective runs (Finding 4).
    _ENV_KEYS = ['SOLEN_MODEL_URL', 'SOLEN_MODEL_SHA256', 'SOLEN_INTERVAL', 'SOLEN_NO_UPDATE']

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.home = self.tmp.name

    def tearDown(self):
        for k in self._ENV_KEYS:
            os.environ.pop(k, None)
        self.tmp.cleanup()

    def _clear_env(self):
        for k in self._ENV_KEYS:
            if k in os.environ:
                del os.environ[k]

    def test_defaults_when_no_config(self):
        self._clear_env()
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('interval'), 600)
        self.assertFalse(bool(c.get('no_update')))
        self.assertIsNone(c.get('model_url'))
        self.assertIsNone(c.get('model_sha256'))

    def test_file_config_used(self):
        self._clear_env()
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'model_url': 'file:///x', 'interval': 123, 'no_update': True})
            c = cfg.load_config()
        self.assertEqual(c.get('interval'), 123)
        self.assertTrue(bool(c.get('no_update')))
        self.assertEqual(c.get('model_url'), 'file:///x')

    def test_env_overrides_file(self):
        self._clear_env()
        os.environ['SOLEN_MODEL_URL'] = 'https://example.com/w.json'
        os.environ['SOLEN_MODEL_SHA256'] = 'abcd'
        os.environ['SOLEN_INTERVAL'] = '45'
        os.environ['SOLEN_NO_UPDATE'] = '1'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'model_url': 'file:///x', 'interval': 123, 'no_update': False})
            c = cfg.load_config()
        self.assertEqual(c.get('interval'), 45)
        self.assertTrue(bool(c.get('no_update')))
        self.assertEqual(c.get('model_url'), 'https://example.com/w.json')
        self.assertEqual(c.get('model_sha256'), 'abcd')

    def test_bad_env_interval_keeps_file(self):
        self._clear_env()
        os.environ['SOLEN_INTERVAL'] = 'notanint'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'interval': 200})
            c = cfg.load_config()
        self.assertEqual(c.get('interval'), 200)

    def test_no_update_false_values(self):
        self._clear_env()
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'no_update': True})
        for val in ['0', 'false', 'no']:
            os.environ['SOLEN_NO_UPDATE'] = val
            with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
                c = cfg.load_config()
            self.assertFalse(bool(c.get('no_update')))

    def test_malformed_file_json(self):
        self._clear_env()
        solen_dir = os.path.join(self.home, '.solen')
        os.makedirs(solen_dir, exist_ok=True)
        bad_path = os.path.join(solen_dir, 'config.json')
        with open(bad_path, 'w') as f:
            f.write('not json')
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('interval'), 600)
        self.assertIsNone(c.get('model_url'))


class TestConfigAliases(unittest.TestCase):
    """Cover env vars whose name doesn't follow the SOLEN_<FIELD> pattern."""

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.home = self.tmp.name
        self._cleanup_env_keys = [
            'SOLEN_MODEL_PIN_SHA256',
            'SOLEN_METRICS_HTTP',
            'SOLEN_DRIFT_Z',
            'SOLEN_ALERT_WEBHOOK',
        ]
        for k in self._cleanup_env_keys:
            os.environ.pop(k, None)

    def tearDown(self):
        for k in self._cleanup_env_keys:
            os.environ.pop(k, None)
        self.tmp.cleanup()

    def test_pin_sha_alias(self):
        os.environ['SOLEN_MODEL_PIN_SHA256'] = 'a' * 64
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('pinned_model_sha256'), 'a' * 64)

    def test_metrics_http_alias(self):
        os.environ['SOLEN_METRICS_HTTP'] = '0'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertFalse(c.get('metrics_http_enabled'))

    def test_drift_z_alias(self):
        os.environ['SOLEN_DRIFT_Z'] = '6.5'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('drift_z_threshold'), 6.5)

    def test_alert_webhook_alias(self):
        os.environ['SOLEN_ALERT_WEBHOOK'] = 'https://example.com/hook'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('alert_webhook_url'), 'https://example.com/hook')


class TestAliasedFieldsFromConfigFile(unittest.TestCase):
    """Finding 1: fields wired through validation aliases (the _ENV_ALIASES
    set) must populate from config.json keyed by FIELD NAME, not just from
    their SOLEN_* env alias. Before populate_by_name=True these file values
    were silently dropped and reset to defaults, disabling operator-set model
    pinning and alerting."""

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.home = self.tmp.name
        # Ensure no env alias is set so the file value is what we observe.
        self._cleanup = [
            'SOLEN_MODEL_PIN_SHA256',
            'SOLEN_METRICS_HTTP',
            'SOLEN_METRICS_PORT',
            'SOLEN_METRICS_HTTP_PORT',
            'SOLEN_METRICS_HTTP_ADDR',
            'SOLEN_DRIFT_Z',
            'SOLEN_ALERT_WEBHOOK',
        ]
        for k in self._cleanup:
            os.environ.pop(k, None)

    def tearDown(self):
        for k in self._cleanup:
            os.environ.pop(k, None)
        self.tmp.cleanup()

    def test_pinned_model_sha256_round_trips_from_config_file(self):
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'pinned_model_sha256': 'b' * 64})
            c = cfg.load_config()
        self.assertEqual(c.get('pinned_model_sha256'), 'b' * 64)

    def test_alert_webhook_url_round_trips_from_config_file(self):
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'alert_webhook_url': 'https://hook.example/x'})
            c = cfg.load_config()
        self.assertEqual(c.get('alert_webhook_url'), 'https://hook.example/x')

    def test_metrics_http_enabled_round_trips_from_config_file(self):
        # Default is True; the file value False must survive the merge.
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'metrics_http_enabled': False})
            c = cfg.load_config()
        self.assertFalse(c.get('metrics_http_enabled'))

    def test_metrics_http_port_round_trips_from_config_file(self):
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'metrics_http_port': 1234})
            c = cfg.load_config()
        self.assertEqual(c.get('metrics_http_port'), 1234)

    def test_drift_z_threshold_round_trips_from_config_file(self):
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'drift_z_threshold': 7.5})
            c = cfg.load_config()
        self.assertEqual(c.get('drift_z_threshold'), 7.5)

    def test_all_five_aliased_fields_round_trip_together(self):
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(
                self.home,
                {
                    'pinned_model_sha256': 'c' * 64,
                    'alert_webhook_url': 'https://hook.example/all',
                    'metrics_http_enabled': False,
                    'metrics_http_port': 4321,
                    'drift_z_threshold': 9.0,
                },
            )
            c = cfg.load_config()
        self.assertEqual(c.get('pinned_model_sha256'), 'c' * 64)
        self.assertEqual(c.get('alert_webhook_url'), 'https://hook.example/all')
        self.assertFalse(c.get('metrics_http_enabled'))
        self.assertEqual(c.get('metrics_http_port'), 4321)
        self.assertEqual(c.get('drift_z_threshold'), 9.0)

    def test_env_alias_still_works_for_aliased_fields(self):
        # The fix must NOT break env-var loading via the SOLEN_* alias.
        os.environ['SOLEN_MODEL_PIN_SHA256'] = 'a' * 64
        os.environ['SOLEN_ALERT_WEBHOOK'] = 'https://hook.example/env'
        os.environ['SOLEN_METRICS_HTTP'] = '0'
        os.environ['SOLEN_DRIFT_Z'] = '6.5'
        os.environ['SOLEN_METRICS_PORT'] = '9999'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('pinned_model_sha256'), 'a' * 64)
        self.assertEqual(c.get('alert_webhook_url'), 'https://hook.example/env')
        self.assertFalse(c.get('metrics_http_enabled'))
        self.assertEqual(c.get('drift_z_threshold'), 6.5)
        self.assertEqual(c.get('metrics_http_port'), 9999)

    def test_env_alias_overrides_config_file_for_aliased_field(self):
        # Env precedence over file must hold for aliased fields too.
        os.environ['SOLEN_MODEL_PIN_SHA256'] = 'a' * 64
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'pinned_model_sha256': 'b' * 64})
            c = cfg.load_config()
        self.assertEqual(c.get('pinned_model_sha256'), 'a' * 64)

    # Finding 1: env-over-file precedence for a field that accepts MULTIPLE env
    # aliases. metrics_http_port accepts both SOLEN_METRICS_HTTP_PORT (primary)
    # and the legacy SOLEN_METRICS_PORT. Setting EITHER must beat config.json.
    def test_primary_env_alias_overrides_config_file_for_multi_alias_field(self):
        os.environ['SOLEN_METRICS_HTTP_PORT'] = '5555'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'metrics_http_port': 1234})
            c = cfg.load_config()
        self.assertEqual(c.get('metrics_http_port'), 5555)

    def test_legacy_env_alias_overrides_config_file_for_multi_alias_field(self):
        os.environ['SOLEN_METRICS_PORT'] = '6666'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'metrics_http_port': 1234})
            c = cfg.load_config()
        self.assertEqual(c.get('metrics_http_port'), 6666)

    def test_single_alias_field_still_env_overrides_file(self):
        # Regression guard: the multi-alias fix must not break single-alias /
        # prefix-derived fields' env-over-file precedence.
        os.environ['SOLEN_INTERVAL'] = '45'
        try:
            with patch(
                'apps.agent.solen_agent.runtime.config.os.path.expanduser',
                return_value=self.home,
            ):
                write_config(self.home, {'interval': 123})
                c = cfg.load_config()
            self.assertEqual(c.get('interval'), 45)
        finally:
            os.environ.pop('SOLEN_INTERVAL', None)

    # Finding 2: metrics_http_addr must actually load from config.json / env.
    def test_metrics_http_addr_round_trips_from_config_file(self):
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'metrics_http_addr': '0.0.0.0'})
            c = cfg.load_config()
        self.assertEqual(c.get('metrics_http_addr'), '0.0.0.0')

    def test_metrics_http_addr_defaults_to_loopback(self):
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('metrics_http_addr'), '127.0.0.1')

    def test_metrics_http_addr_env_alias_works(self):
        os.environ['SOLEN_METRICS_HTTP_ADDR'] = '10.0.0.5'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('metrics_http_addr'), '10.0.0.5')

    def test_metrics_http_addr_env_overrides_config_file(self):
        os.environ['SOLEN_METRICS_HTTP_ADDR'] = '10.0.0.5'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'metrics_http_addr': '0.0.0.0'})
            c = cfg.load_config()
        self.assertEqual(c.get('metrics_http_addr'), '10.0.0.5')


class TestConfigSecurityHardening(unittest.TestCase):
    """Critic-driven regression tests for blockers fixed in Phase 2b."""

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.home = self.tmp.name
        self._cleanup = [
            'SOLEN_METRICS_PORT',
            'SOLEN_METRICS_HTTP_PORT',
            'SOLEN_TELEMETRY_EXPORTER',
            'SOLEN_INTERVAL',
            'pinned_model_sha256',
            'alert_webhook_url',
        ]
        for k in self._cleanup:
            os.environ.pop(k, None)

    def tearDown(self):
        for k in self._cleanup:
            os.environ.pop(k, None)
        self.tmp.cleanup()

    def test_legacy_metrics_port_alias_honored(self):
        # Critic blocker #1: SOLEN_METRICS_PORT was honored by the old code but
        # silently ignored by the first pydantic-settings cut.
        os.environ['SOLEN_METRICS_PORT'] = '9999'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('metrics_http_port'), 9999)

    def test_unprefixed_field_name_is_NOT_accepted_as_env(self):
        # Critic blocker #3: previous AliasChoices listed the bare lowercase
        # field name as a valid env source, so `pinned_model_sha256=...`
        # (no SOLEN_ prefix) would override security-sensitive settings.
        os.environ['pinned_model_sha256'] = 'attacker-controlled'
        os.environ['alert_webhook_url'] = 'http://attacker.example/'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertIsNone(c.get('pinned_model_sha256'))
        self.assertIsNone(c.get('alert_webhook_url'))

    def test_load_does_not_mutate_live_environ(self):
        # Finding: load_config used to del/restore os.environ around the
        # pydantic load, so a concurrent reader could see a guarded int var
        # transiently missing. It must now build from a sanitized COPY and
        # never touch the live environment.
        os.environ['SOLEN_INTERVAL'] = 'notanint'  # would be quarantined

        observed_missing = {'hit': False}
        original_dict = type(os.environ).__delitem__

        def _tracking_delitem(self, key):
            if key == 'SOLEN_INTERVAL':
                observed_missing['hit'] = True
            return original_dict(self, key)

        with patch.object(type(os.environ), '__delitem__', _tracking_delitem):
            with patch(
                'apps.agent.solen_agent.runtime.config.os.path.expanduser',
                return_value=self.home,
            ):
                cfg.load_config()

        # The malformed var was never deleted from the live os.environ.
        assert observed_missing['hit'] is False
        self.assertEqual(os.environ.get('SOLEN_INTERVAL'), 'notanint')

    def test_quarantined_env_restored_after_validation_error(self):
        # Critic blocker #2: a validator failure mid-load left quarantined
        # env vars permanently deleted from os.environ.
        os.environ['SOLEN_INTERVAL'] = 'notanint'
        os.environ['SOLEN_TELEMETRY_EXPORTER'] = 'BOGUS_VALUE'  # fails Literal validation
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            try:
                cfg.load_config()
            except Exception:
                pass  # validator may raise on the bogus exporter
        # The quarantined int env var must be restored so subsequent loads
        # / subprocesses see it.
        self.assertEqual(os.environ.get('SOLEN_INTERVAL'), 'notanint')


class TestConfigClamping(unittest.TestCase):
    """Verify the validators clamp pathological values rather than crashing."""

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.home = self.tmp.name
        for k in ('SOLEN_INTERVAL', 'SOLEN_DRIFT_WINDOW', 'SOLEN_TELEMETRY_BATCH_SIZE'):
            os.environ.pop(k, None)

    def tearDown(self):
        for k in ('SOLEN_INTERVAL', 'SOLEN_DRIFT_WINDOW', 'SOLEN_TELEMETRY_BATCH_SIZE'):
            os.environ.pop(k, None)
        self.tmp.cleanup()

    def test_interval_clamped_to_minimum_30(self):
        os.environ['SOLEN_INTERVAL'] = '5'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('interval'), 30)

    def test_drift_window_clamped_to_minimum_10(self):
        os.environ['SOLEN_DRIFT_WINDOW'] = '3'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('drift_window'), 10)

    def test_batch_size_clamped_to_minimum_1(self):
        os.environ['SOLEN_TELEMETRY_BATCH_SIZE'] = '0'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertEqual(c.get('telemetry_batch_size'), 1)


class TestPreventionDenyUnhashable(unittest.TestCase):
    """The prevention_deny_unhashable knob arms the fail-CLOSED mode in
    runtime/loop.py (FanotifyExecGuard(deny_unhashable=...)). Without the field
    on AgentSettings the merge dropped it and the mode was permanently
    unreachable (always fails open)."""

    _ENV = 'SOLEN_PREVENTION_DENY_UNHASHABLE'

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.home = self.tmp.name
        os.environ.pop(self._ENV, None)

    def tearDown(self):
        os.environ.pop(self._ENV, None)
        self.tmp.cleanup()

    def test_default_is_false(self):
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertIn('prevention_deny_unhashable', c)
        self.assertFalse(c['prevention_deny_unhashable'])

    def test_env_arms_deny_on_unhashable(self):
        os.environ[self._ENV] = '1'
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            c = cfg.load_config()
        self.assertTrue(c['prevention_deny_unhashable'])

    def test_config_file_arms_deny_on_unhashable(self):
        with patch('apps.agent.solen_agent.runtime.config.os.path.expanduser', return_value=self.home):
            write_config(self.home, {'prevention_deny_unhashable': True})
            c = cfg.load_config()
        self.assertTrue(c['prevention_deny_unhashable'])


if __name__ == '__main__':
    unittest.main()


