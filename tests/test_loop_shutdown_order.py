"""Shutdown ordering: the signal PRODUCERS (watchdog, guard, event_source,
sampler) must be stopped BEFORE the telemetry client. tel.stop() performs a
final drain, so a producer still running after that drain could submit a last
tamper_*/prevention_block record to a stopped client and lose it.
"""

from __future__ import annotations

import os
import signal
import unittest
from unittest.mock import patch

from apps.agent.solen_agent.runtime import loop


class _Recorder:
    def __init__(self, name, order):
        self._name = name
        self._order = order

    def start(self):
        return None

    def stop(self):
        self._order.append(self._name)


class TestShutdownOrder(unittest.TestCase):
    def test_producers_stopped_before_telemetry(self):
        order: list[str] = []

        def _named(name):
            def _factory(*_a, **_k):
                return _Recorder(name, order)
            return _factory

        def _run_once_request_stop(*_a, **_k):
            # Deliver a real SIGTERM; run_loop's installed handler flips the
            # loop's stop flag, so the loop exits after this first tick.
            os.kill(os.getpid(), signal.SIGTERM)

        cfg = {
            'watchdog_enabled': True,
            'prevention_enabled': False,
            'metrics_enabled': False,
            'drift_enabled': False,
        }

        with (
            patch.object(loop, 'TelemetryClient', _named('tel')),
            patch.object(loop, 'AgentWatchdog', _named('watchdog')),
            patch.object(loop, 'build_event_source',
                         lambda *_a, **_k: _Recorder('event_source', order)),
            patch.object(loop, 'Metrics', lambda *_a, **_k: object()),
            patch.object(loop, 'run_once', _run_once_request_stop),
            patch.object(loop.enroll_module, 'heartbeat_if_enrolled',
                         lambda *_a, **_k: None),
        ):
            loop.run_loop(30, no_update=True, cfg=cfg)

        # Every producer must be stopped strictly before the telemetry client.
        self.assertIn('tel', order)
        tel_idx = order.index('tel')
        for producer in ('watchdog', 'event_source'):
            self.assertIn(producer, order)
            self.assertLess(
                order.index(producer), tel_idx,
                f'{producer} must stop before tel; got order {order}',
            )


if __name__ == '__main__':
    unittest.main()
