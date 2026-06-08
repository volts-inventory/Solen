"""run_once event-source wiring: the drained event window must reach the
logged inference record's features, and run_once must stay callable with no
event source (the --once path and legacy callers)."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from apps.agent.solen_agent.runtime import loop


class _FakeModel:
    feature_names = ['proc_count', 'evt_exec_count', 'evt_short_lived_count', 'evt_new_outbound_count']

    def predict_proba(self, vector):
        return 0.0

    def predict_label(self, vector):
        return 0

    def explain_top(self, features, top_k=3):
        return []


class _FakeCollector:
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


class _FakeTel:
    def submit(self, rec):
        return None

    def stop(self):
        return None


class _FakeEventSource:
    def __init__(self, summary, available=True):
        self._summary = summary
        self._available = available

    def is_available(self):
        return self._available

    def drain_window(self):
        return dict(self._summary)

    def start(self):
        return None

    def stop(self):
        return None


def _run_once_capturing(event_source, cfg=None):
    """Run run_once with model/collector/side-effects stubbed; return the
    inference record passed to log.log_event."""
    captured = {}

    def _capture(record):
        if record.get('event') == 'inference':
            captured['record'] = record

    with (
        patch.object(loop, 'load_model', return_value=(_FakeModel(), 'active')),
        patch.object(loop, 'build_collector', return_value=_FakeCollector()),
        patch.object(loop.log, 'log_event', side_effect=_capture),
        patch.object(loop.log, 'log_error'),
        patch.object(loop.policy_module, 'fetch_policy'),
        patch.object(loop.probes_module, 'drain_pending'),
        patch('builtins.print'),
    ):
        loop.run_once(
            no_update=True,
            cfg=cfg or {},
            tel=_FakeTel(),
            event_source=event_source,
        )
    return captured.get('record')


class TestRunOnceEventWiring(unittest.TestCase):
    def test_event_summary_reaches_logged_features(self):
        src = _FakeEventSource({
            'evt_exec_count': 4.0,
            'evt_short_lived_count': 2.0,
            'evt_new_outbound_count': 1.0,
        })
        record = _run_once_capturing(src)
        self.assertIsNotNone(record)
        feats = record['features']
        self.assertEqual(feats['evt_exec_count'], 4.0)
        self.assertEqual(feats['evt_short_lived_count'], 2.0)
        self.assertEqual(feats['evt_new_outbound_count'], 1.0)

    def test_model_source_reflects_loaded_source_not_restat(self):
        """Finding 9: model_source must come from the source load_model()
        actually used, not a fresh re-stat of model.json (which can disagree
        if an update/rollback swaps the file mid-tick)."""
        captured = {}

        def _capture(record):
            if record.get('event') == 'inference':
                captured['record'] = record

        with (
            # load_model reports it loaded the bundled weights this tick...
            patch.object(loop, 'load_model', return_value=(_FakeModel(), 'bundled')),
            patch.object(loop, 'build_collector', return_value=_FakeCollector()),
            # ...even though an on-disk model.json exists (a re-stat would
            # have wrongly reported 'active').
            patch.object(loop.os.path, 'isfile', return_value=True),
            patch.object(loop.log, 'log_event', side_effect=_capture),
            patch.object(loop.log, 'log_error'),
            patch.object(loop.policy_module, 'fetch_policy'),
            patch.object(loop.probes_module, 'drain_pending'),
            patch('builtins.print'),
        ):
            loop.run_once(
                no_update=True, cfg={}, tel=_FakeTel(), event_source=None
            )
        self.assertEqual(captured['record']['model_source'], 'bundled')

    def test_no_event_source_defaults_to_zero(self):
        # The --once / legacy path: run_once callable without an event source.
        record = _run_once_capturing(None)
        self.assertIsNotNone(record)
        feats = record['features']
        self.assertEqual(feats['evt_exec_count'], 0.0)
        self.assertEqual(feats['evt_short_lived_count'], 0.0)
        self.assertEqual(feats['evt_new_outbound_count'], 0.0)

    def test_unavailable_source_logs_unavailable_when_requested(self):
        src = _FakeEventSource({}, available=False)
        events = []

        def _capture(record):
            events.append(record.get('event'))

        with (
            patch.object(loop, 'load_model', return_value=(_FakeModel(), 'active')),
            patch.object(loop, 'build_collector', return_value=_FakeCollector()),
            patch.object(loop.log, 'log_event', side_effect=_capture),
            patch.object(loop.log, 'log_error'),
            patch.object(loop.policy_module, 'fetch_policy'),
            patch.object(loop.probes_module, 'drain_pending'),
            patch('builtins.print'),
        ):
            loop.run_once(
                no_update=True,
                cfg={'events_enabled': True},
                tel=_FakeTel(),
                event_source=src,
            )
        self.assertIn('event_source_unavailable', events)


class TestInferenceTelemetryEnrichment(unittest.TestCase):
    def test_submitted_record_carries_severity_explain_features(self):
        """The backend (and response-policy match_driver/match_severity) must
        see the drivers + severity, not just an opaque proba."""
        captured = {}

        class _CapturingTel:
            def submit(self, rec):
                if rec.get('event') == 'inference':
                    captured['rec'] = rec

            def stop(self):
                return None

        with (
            patch.object(loop, 'load_model', return_value=(_FakeModel(), 'active')),
            patch.object(loop, 'build_collector', return_value=_FakeCollector()),
            patch.object(loop.log, 'log_event'),
            patch.object(loop.log, 'log_error'),
            patch.object(loop.policy_module, 'fetch_policy'),
            patch.object(loop.probes_module, 'drain_pending'),
            patch('builtins.print'),
        ):
            loop.run_once(no_update=True, cfg={}, tel=_CapturingTel(), event_source=None)

        rec = captured.get('rec')
        self.assertIsNotNone(rec)
        self.assertIn('severity', rec)
        self.assertIn(rec['severity'], {'info', 'low', 'medium', 'high', 'critical'})
        self.assertIsInstance(rec.get('explain'), list)
        self.assertIsInstance(rec.get('features'), dict)

    def test_severity_for_scales_with_confidence(self):
        self.assertEqual(loop._severity_for(0, 0.99), 'info')   # benign stays quiet
        self.assertEqual(loop._severity_for(1, 0.95), 'critical')
        self.assertEqual(loop._severity_for(1, 0.75), 'high')
        self.assertEqual(loop._severity_for(1, 0.55), 'medium')
        self.assertEqual(loop._severity_for(1, 0.40), 'low')


if __name__ == '__main__':
    unittest.main()
