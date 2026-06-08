import json
import os
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch


class TestEnrollment(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        # Both enroll and log resolve ~/.solen via os.path.expanduser; redirect both.
        self._patches = [
            patch(
                'apps.agent.solen_agent.runtime.enroll.os.path.expanduser',
                return_value=self.tmp.name,
            ),
            patch(
                'apps.agent.solen_agent.runtime.log.os.path.expanduser',
                return_value=self.tmp.name,
            ),
        ]
        for p in self._patches:
            p.start()
        # NOTE: both patches target the *same* global (`os.path.expanduser` —
        # `enroll.os` and `log.os` are the one `os` module), so mock stacks
        # them. They MUST be stopped in reverse order (see tearDown); stopping
        # forward leaves the first mock installed and leaks a (since-deleted)
        # temp path into every later test's `expanduser('~')`.

        from apps.agent.solen_agent.runtime import enroll as enroll_mod
        from apps.agent.solen_agent.runtime import log as log_mod
        log_mod._logger = None
        self.enroll = enroll_mod
        self.log_mod = log_mod

    def tearDown(self):
        if self.log_mod._logger is not None:
            for h in list(self.log_mod._logger.handlers):
                h.close()
                self.log_mod._logger.removeHandler(h)
            self.log_mod._logger = None
        # Reverse order: these patches stack on the same global attribute, so
        # they must unwind LIFO or the first mock leaks past this test.
        for p in reversed(self._patches):
            p.stop()
        self.tmp.cleanup()

    def _clear_env(self):
        for k in ('SOLEN_BACKEND_URL', 'SOLEN_ORG_TOKEN'):
            os.environ.pop(k, None)

    def test_enroll_missing_token_returns_error(self):
        self._clear_env()
        result = self.enroll.enroll(backend_url='http://example.com')
        self.assertEqual(result.get('error'), 'missing_org_token')

    def test_enroll_success_persists_identity(self):
        self._clear_env()
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {'agent_id': 'abc-123', 'api_key': 'secret-key'}
        with patch(
            'apps.agent.solen_agent.runtime.enroll.requests.post',
            return_value=fake_resp,
        ) as post:
            result = self.enroll.enroll(
                backend_url='http://example.com',
                org_token='org-tok',
            )
        self.assertEqual(result, {'enrolled': True, 'agent_id': 'abc-123'})
        post.assert_called_once()
        # Identity persisted
        path = os.path.join(self.tmp.name, '.solen', 'state', 'agent_identity.json')
        with open(path) as f:
            saved = json.load(f)
        self.assertEqual(saved, {'agent_id': 'abc-123', 'api_key': 'secret-key'})

    @unittest.skipUnless(os.name == 'posix', 'POSIX file-mode test')
    def test_identity_file_is_mode_0600(self):
        # Finding 7: the API-key file must be created 0600 (owner-only), not
        # world-readable under the process umask with a chmod TOCTOU window.
        self._clear_env()
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {'agent_id': 'a', 'api_key': 'k'}
        with patch(
            'apps.agent.solen_agent.runtime.enroll.requests.post',
            return_value=fake_resp,
        ):
            self.enroll.enroll(backend_url='http://example.com', org_token='org-tok')
        path = os.path.join(self.tmp.name, '.solen', 'state', 'agent_identity.json')
        mode = os.stat(path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_enroll_non_2xx_returns_error(self):
        self._clear_env()
        fake_resp = MagicMock()
        fake_resp.status_code = 401
        fake_resp.text = 'invalid_org_token'
        with patch(
            'apps.agent.solen_agent.runtime.enroll.requests.post',
            return_value=fake_resp,
        ):
            result = self.enroll.enroll(
                backend_url='http://example.com',
                org_token='bad',
            )
        self.assertEqual(result.get('error'), 'enroll_failed')
        self.assertEqual(result.get('status'), 401)

    def test_enroll_network_error_returns_error(self):
        self._clear_env()
        import requests as r
        with patch(
            'apps.agent.solen_agent.runtime.enroll.requests.post',
            side_effect=r.ConnectionError('boom'),
        ):
            result = self.enroll.enroll(
                backend_url='http://example.com',
                org_token='ok',
            )
        self.assertEqual(result.get('error'), 'enroll_request_error')

    def test_load_identity_returns_none_when_absent(self):
        self.assertIsNone(self.enroll.load_identity())

    def test_heartbeat_if_enrolled_no_backend_returns_false(self):
        self._clear_env()
        # No SOLEN_BACKEND_URL set → no-op
        self.assertFalse(self.enroll.heartbeat_if_enrolled('1.0.0'))

    def test_heartbeat_success_returns_true(self):
        self._clear_env()
        fake = MagicMock()
        fake.status_code = 200
        with patch(
            'apps.agent.solen_agent.runtime.enroll.requests.post',
            return_value=fake,
        ) as post:
            ok = self.enroll.send_heartbeat(
                'http://example.com',
                'agent-1',
                'key-1',
                '1.0.0',
            )
        self.assertTrue(ok)
        # Verify the URL and the API key header
        args, kwargs = post.call_args
        self.assertIn('/v1/agents/agent-1/heartbeat', args[0])
        self.assertEqual(kwargs.get('headers', {}).get('X-API-Key'), 'key-1')


if __name__ == '__main__':
    unittest.main()
