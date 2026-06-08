"""Prometheus metrics behavior."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from apps.agent.solen_agent.runtime.metrics import Metrics, MetricsServer


class TestMetrics(unittest.TestCase):
    def setUp(self):
        self.m = Metrics()

    def _render(self) -> str:
        return self.m.render().decode('utf-8')

    def test_inference_counter_and_histogram(self):
        self.m.inc_inference(12.5)
        self.m.inc_inference(45.0)
        body = self._render()
        # Counter
        self.assertIn('solen_inference_total 2.0', body)
        # Histogram exposes _count, _sum, and _bucket lines
        self.assertIn('solen_inference_latency_ms_count 2.0', body)
        self.assertIn('solen_inference_latency_ms_sum 57.5', body)
        self.assertIn('solen_inference_latency_ms_bucket', body)

    def test_queue_size_gauge_set_and_resettable(self):
        self.m.set_queue_size(42)
        self.assertIn('solen_telemetry_queue_size 42.0', self._render())
        self.m.set_queue_size(0)
        self.assertIn('solen_telemetry_queue_size 0.0', self._render())

    def test_telemetry_drops_counter_starts_at_zero(self):
        # Critic-flagged gap: drops were previously lost to logs only.
        self.assertIn('solen_telemetry_drops_total 0.0', self._render())
        self.m.inc_telemetry_drop()
        self.m.inc_telemetry_drop()
        self.m.inc_telemetry_drop()
        self.assertIn('solen_telemetry_drops_total 3.0', self._render())

    def test_circuit_open_counter(self):
        self.assertIn('solen_telemetry_circuit_open_total 0.0', self._render())
        self.m.inc_telemetry_circuit_open()
        self.assertIn('solen_telemetry_circuit_open_total 1.0', self._render())

    def test_render_includes_help_and_type_lines(self):
        # prometheus_client emits these automatically — the previous custom
        # text formatter did NOT, which broke rich Prometheus features.
        body = self._render()
        self.assertIn('# HELP solen_inference_total', body)
        self.assertIn('# TYPE solen_inference_total counter', body)
        self.assertIn('# HELP solen_telemetry_queue_size', body)
        self.assertIn('# TYPE solen_telemetry_queue_size gauge', body)
        self.assertIn('# HELP solen_inference_latency_ms', body)
        self.assertIn('# TYPE solen_inference_latency_ms histogram', body)

    def test_separate_metrics_instances_have_isolated_registries(self):
        # Avoid the global REGISTRY singleton collision that bites tests.
        a = Metrics()
        b = Metrics()
        a.inc_inference(1.0)
        self.assertIn('solen_inference_total 1.0', a.render().decode('utf-8'))
        self.assertIn('solen_inference_total 0.0', b.render().decode('utf-8'))


class TestTelemetryWiring(unittest.TestCase):
    """The TelemetryClient bumps the new counters on backpressure events."""

    def test_telemetry_client_accepts_metrics_arg_without_breaking_old_callers(self):
        from apps.agent.solen_agent.runtime.telemetry import TelemetryClient
        # Old call site with no metrics arg still works
        old = TelemetryClient({'telemetry_enabled': False}, on_error=None)
        self.assertIsNone(old.metrics)

        # New call site with metrics arg
        m = Metrics()
        new = TelemetryClient({'telemetry_enabled': False}, on_error=None, metrics=m)
        self.assertIs(new.metrics, m)


class TestQueueSizeGaugeSampledInLoop(unittest.TestCase):
    """Finding 6: run_once must sample the telemetry backlog into the
    queue-depth gauge so backpressure / queue growth is observable."""

    def test_run_once_updates_queue_size_gauge(self):
        from apps.agent.solen_agent.runtime import loop

        class _FakeModel:
            feature_names = ['proc_count']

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

        class _TelWithDepth:
            def submit(self, rec):
                return None

            def stop(self):
                return None

            def queue_depth(self):
                return 7

        m = Metrics()
        with (
            patch.object(loop, 'load_model', return_value=(_FakeModel(), 'active')),
            patch.object(loop, 'build_collector', return_value=_FakeCollector()),
            patch.object(loop.log, 'log_event'),
            patch.object(loop.log, 'log_error'),
            patch.object(loop.policy_module, 'fetch_policy'),
            patch.object(loop.probes_module, 'drain_pending'),
            patch('builtins.print'),
        ):
            loop.run_once(
                no_update=True,
                cfg={},
                tel=_TelWithDepth(),
                metrics=m,
                event_source=None,
            )
        self.assertIn('solen_telemetry_queue_size 7.0', m.render().decode('utf-8'))


class TestMetricsServerBind(unittest.TestCase):
    """Finding 10: MetricsServer must bind loopback by default, not 0.0.0.0,
    and expose the bind address as a config knob."""

    def test_default_bind_is_loopback(self):
        m = Metrics()
        srv = MetricsServer(m, port=0)
        self.assertEqual(srv.addr, '127.0.0.1')
        with patch(
            'apps.agent.solen_agent.runtime.metrics.start_http_server',
            return_value=(None, None),
        ) as start:
            srv.start()
        _args, kwargs = start.call_args
        self.assertEqual(kwargs.get('addr'), '127.0.0.1')

    def test_bind_address_is_configurable(self):
        m = Metrics()
        srv = MetricsServer(m, port=0, addr='0.0.0.0')
        self.assertEqual(srv.addr, '0.0.0.0')
        with patch(
            'apps.agent.solen_agent.runtime.metrics.start_http_server',
            return_value=(None, None),
        ) as start:
            srv.start()
        _args, kwargs = start.call_args
        self.assertEqual(kwargs.get('addr'), '0.0.0.0')

    def test_empty_addr_falls_back_to_loopback(self):
        srv = MetricsServer(Metrics(), port=0, addr='')
        self.assertEqual(srv.addr, '127.0.0.1')


if __name__ == '__main__':
    unittest.main()
