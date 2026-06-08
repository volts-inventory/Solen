import unittest

from apps.agent.solen_agent.core import extract_features


class DummyCollector:
    def __init__(self, os_name):
        self.os_name = os_name

    def list_processes(self):
        return []

    def count_suspicious_process_names(self):
        return 0

    def count_unsigned_binaries(self):
        return 0

    def count_hidden_files(self):
        return 0

    def count_unusual_listen_ports(self):
        return 0

    def kernel_anomaly_score(self):
        return 0.0

    def count_suspicious_parent_child_pairs(self):
        return 0

    def count_exec_from_unusual_path(self):
        return 0

    def count_masquerade_procs(self):
        return 0

    def count_encoded_cmdlines(self):
        return 0

    def uptime_hours(self):
        return 1.0


class TestFeatureConsistency(unittest.TestCase):
    def test_feature_keys_consistent(self):
        darwin = extract_features(DummyCollector('darwin'))
        linux = extract_features(DummyCollector('linux'))
        windows = extract_features(DummyCollector('windows'))

        keys = set(darwin.keys()) | set(linux.keys()) | set(windows.keys())
        # Ensure OS flags present
        for f in ['os_darwin', 'os_windows', 'os_linux']:
            self.assertIn(f, keys)
        # Ensure core metrics present
        for f in [
            'proc_count',
            'suspicious_names',
            'unsigned_bins',
            'hidden_files',
            'unusual_ports',
            'kernel_anomalies',
            'suspicious_parent_pairs',
            'uptime_hours',
            'avg_cpu',
            'avg_mem',
            'exec_from_unusual_path',
            'masquerade_count',
            'encoded_cmdline_count',
        ]:
            self.assertIn(f, keys)

    def test_new_behavioral_keys_present_and_capability_gated(self):
        # A collector lacking the new methods must still get the keys (0.0).
        class Minimal:
            def list_processes(self):
                return []

            def count_suspicious_process_names(self):
                return 0

            def count_unsigned_binaries(self):
                return 0

            def count_hidden_files(self):
                return 0

            def count_unusual_listen_ports(self):
                return 0

            def kernel_anomaly_score(self):
                return 0.0

            def uptime_hours(self):
                return 1.0

        out = extract_features(Minimal())
        for f in ['exec_from_unusual_path', 'masquerade_count', 'encoded_cmdline_count']:
            self.assertIn(f, out)
            self.assertEqual(out[f], 0.0)

    def test_event_window_keys_default_to_zero(self):
        # With no event_summary, the evt_* keys are present and 0.0 — keeps
        # the --once path and legacy callers backward compatible.
        out = extract_features(DummyCollector('linux'))
        for f in ['evt_exec_count', 'evt_short_lived_count', 'evt_new_outbound_count']:
            self.assertIn(f, out)
            self.assertEqual(out[f], 0.0)

    def test_event_window_keys_reflect_provided_summary(self):
        summary = {
            'evt_exec_count': 7.0,
            'evt_short_lived_count': 3.0,
            'evt_new_outbound_count': 5.0,
        }
        out = extract_features(DummyCollector('linux'), event_summary=summary)
        self.assertEqual(out['evt_exec_count'], 7.0)
        self.assertEqual(out['evt_short_lived_count'], 3.0)
        self.assertEqual(out['evt_new_outbound_count'], 5.0)

    def test_legacy_call_shapes_still_work(self):
        # extract_features(collector) and extract_features(collector, budgets)
        # must both keep working unchanged.
        c = DummyCollector('linux')
        self.assertIn('proc_count', extract_features(c))
        self.assertIn('proc_count', extract_features(c, {'list_processes': 100.0}))


if __name__ == '__main__':
    unittest.main()


