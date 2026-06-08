import json
import os
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch


class TestStructuredLogger(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        # Force the logger to write under our temp HOME by patching expanduser
        # in the log module before it builds the file handler.
        self.expanduser_patcher = patch(
            'apps.agent.solen_agent.runtime.log.os.path.expanduser',
            return_value=self.tmp.name,
        )
        self.expanduser_patcher.start()

        # Reset the singleton so the next get_logger() rebuilds against the
        # patched HOME. The test_log module also clears handlers after each
        # test so log lines don't bleed into other tests.
        from apps.agent.solen_agent.runtime import log as log_mod
        log_mod._logger = None
        self.log_mod = log_mod

    def tearDown(self):
        # Detach handlers so the temp file isn't kept open across tests.
        if self.log_mod._logger is not None:
            for h in list(self.log_mod._logger.handlers):
                h.close()
                self.log_mod._logger.removeHandler(h)
            self.log_mod._logger = None
        self.expanduser_patcher.stop()
        self.tmp.cleanup()

    def _read_log_lines(self):
        path = os.path.join(self.tmp.name, '.solen', 'logs.jsonl')
        with open(path) as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_log_event_writes_jsonl_with_baseline_fields(self):
        self.log_mod.log_event({'event': 'inference', 'proba': 0.42, 'label': 1})
        lines = self._read_log_lines()
        self.assertEqual(len(lines), 1)
        rec = lines[0]
        self.assertEqual(rec['event'], 'inference')
        self.assertEqual(rec['proba'], 0.42)
        self.assertEqual(rec['label'], 1)
        # Baseline fields injected
        self.assertIn('ts', rec)
        self.assertIn('hostname', rec)
        self.assertIn('os', rec)

    def test_log_error_routes_through_event(self):
        self.log_mod.log_error('telemetry_export_error', {'attempt': 3})
        lines = self._read_log_lines()
        self.assertEqual(len(lines), 1)
        rec = lines[0]
        self.assertEqual(rec['event'], 'error')
        self.assertEqual(rec['kind'], 'telemetry_export_error')
        self.assertEqual(rec['details'], {'attempt': 3})

    def test_caller_keys_override_baseline(self):
        # Explicit ts wins over the auto-injected one
        self.log_mod.log_event({'event': 'x', 'ts': 12345})
        lines = self._read_log_lines()
        self.assertEqual(lines[0]['ts'], 12345)


class TestSwallowContextManager(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.expanduser_patcher = patch(
            'apps.agent.solen_agent.runtime.log.os.path.expanduser',
            return_value=self.tmp.name,
        )
        self.expanduser_patcher.start()

        from apps.agent.solen_agent.runtime import log as log_mod
        log_mod._logger = None
        self.log_mod = log_mod

    def tearDown(self):
        if self.log_mod._logger is not None:
            for h in list(self.log_mod._logger.handlers):
                h.close()
                self.log_mod._logger.removeHandler(h)
            self.log_mod._logger = None
        self.expanduser_patcher.stop()
        self.tmp.cleanup()

    def _read_log_lines(self):
        path = os.path.join(self.tmp.name, '.solen', 'logs.jsonl')
        if not os.path.isfile(path):
            return []
        with open(path) as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_no_exception_no_log(self):
        with self.log_mod.swallow('does_not_fire'):
            x = 1 + 1
        self.assertEqual(x, 2)
        self.assertEqual(self._read_log_lines(), [])

    def test_swallowed_exception_logged_with_kind_and_type(self):
        with self.log_mod.swallow('test_kind'):
            raise ValueError('boom')
        # Execution continues after the block — that's the whole point.
        lines = self._read_log_lines()
        self.assertEqual(len(lines), 1)
        rec = lines[0]
        self.assertEqual(rec['event'], 'error')
        self.assertEqual(rec['kind'], 'test_kind')
        self.assertEqual(rec['details']['error'], 'boom')
        self.assertEqual(rec['details']['type'], 'ValueError')

    def test_exc_types_filter_lets_others_propagate(self):
        # Only swallow ValueError; KeyError must propagate.
        with self.assertRaises(KeyError):
            with self.log_mod.swallow('vals_only', exc_types=ValueError):
                raise KeyError('not me')
        # Nothing logged for the KeyError that propagated out.
        self.assertEqual(self._read_log_lines(), [])

    def test_on_error_callback_receives_kind_and_details(self):
        captured = []

        def sink(kind, details):
            captured.append((kind, details))

        with self.log_mod.swallow('telemetry_x', on_error=sink):
            raise RuntimeError('boom')
        self.assertEqual(len(captured), 1)
        kind, details = captured[0]
        self.assertEqual(kind, 'telemetry_x')
        self.assertEqual(details['error'], 'boom')
        self.assertEqual(details['type'], 'RuntimeError')
        # When on_error is provided, the file log is not also written.
        self.assertEqual(self._read_log_lines(), [])

    def test_on_error_failure_falls_back_to_file_log(self):
        def bad_sink(kind, details):
            raise OSError('sink broken')

        with self.log_mod.swallow('feature_x', on_error=bad_sink):
            raise ValueError('original')
        # The original ValueError was swallowed; the sink failure forced a
        # fallback write to the file log so the failure isn't lost.
        lines = self._read_log_lines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]['kind'], 'feature_x')
        self.assertEqual(lines[0]['details']['error'], 'original')


if __name__ == '__main__':
    unittest.main()
