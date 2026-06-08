"""run_detectors orchestration: a fake collector + capturing submit_fn. Each
finding is emitted as an ioa / ioc / memory_anomaly record with severity and
MITRE tags, and a raising engine doesn't break the others."""

from __future__ import annotations

import socket
import unittest
from unittest.mock import patch

from apps.agent.solen_agent.collect import base as collect_base
from apps.agent.solen_agent.collect.ioa import IOAFinding
from apps.agent.solen_agent.runtime import detectors


class _FakeConn:
    def __init__(self, *, status, raddr, conn_type=socket.SOCK_STREAM, pid=1):
        self.status = status
        self.raddr = raddr
        self.type = conn_type
        self.pid = pid


class _FakeCollector:
    def __init__(self, procs=None):
        self._procs = procs or []

    def list_processes(self):
        return list(self._procs)


class _Capture:
    def __init__(self):
        self.records = []

    def __call__(self, rec):
        self.records.append(rec)


def _events(cap):
    return [r['event'] for r in cap.records]


class TestRunDetectors(unittest.TestCase):
    def test_emits_ioa_ioc_and_memory_anomaly(self):
        cap = _Capture()
        ioa_findings = [
            IOAFinding('IOA-001', 'office shell', 'T1059', 'Execution', 'high',
                       {'pid': 1}),
        ]
        mem_rows = [
            {'pid': 5, 'name': 'x', 'anomaly': 'rwx', 'region': 'a-b',
             'path': '', 'mitre': 'T1055'},
        ]
        ioc_findings = [
            {'indicator_type': 'ip', 'value': '203.0.113.9', 'pid': 9,
             'mitre': 'T1071', 'severity': 'critical'},
        ]
        with (
            patch.object(detectors, 'run_ioa', return_value=ioa_findings),
            patch.object(detectors, 'count_suspicious_parent_child_pairs', return_value=1),
            patch.object(detectors, 'scan_memory_anomalies', return_value=mem_rows),
            patch.object(detectors, 'load_iocs', return_value={'ips': {'203.0.113.9'}}),
            patch.object(detectors, 'match_iocs', return_value=ioc_findings),
            patch.object(detectors, '_gather_connections', return_value=[]),
            patch.object(detectors.log, 'log_event'),
            patch.object(detectors.log, 'log_error'),
        ):
            detectors.run_detectors(_FakeCollector([{'pid': 1}]), {}, {}, cap)

        evs = _events(cap)
        self.assertIn('ioa', evs)
        self.assertIn('ioc', evs)
        self.assertIn('memory_anomaly', evs)

        ioa = next(r for r in cap.records if r['event'] == 'ioa')
        self.assertEqual(ioa['severity'], 'high')
        self.assertEqual(ioa['mitre_technique'], 'T1059')
        self.assertEqual(ioa['rule_id'], 'IOA-001')

        mem = next(r for r in cap.records if r['event'] == 'memory_anomaly')
        self.assertEqual(mem['severity'], 'high')
        self.assertEqual(mem['mitre_technique'], 'T1055')

        ioc = next(r for r in cap.records if r['event'] == 'ioc')
        self.assertEqual(ioc['severity'], 'critical')
        self.assertEqual(ioc['mitre_technique'], 'T1071')

    def test_raising_engine_does_not_break_others(self):
        cap = _Capture()
        mem_rows = [{'pid': 5, 'name': 'x', 'anomaly': 'rwx', 'region': 'a-b',
                     'path': '', 'mitre': 'T1055'}]
        with (
            patch.object(detectors, 'run_ioa', side_effect=RuntimeError('boom')),
            patch.object(detectors, 'count_suspicious_parent_child_pairs', return_value=0),
            patch.object(detectors, 'scan_memory_anomalies', return_value=mem_rows),
            patch.object(detectors, 'load_iocs', return_value={}),
            patch.object(detectors, '_gather_connections', return_value=[]),
            patch.object(detectors.log, 'log_event'),
            patch.object(detectors.log, 'log_error') as log_err,
        ):
            # Must not raise.
            detectors.run_detectors(_FakeCollector(), {}, {}, cap)

        # The IOA engine failed, but memscan still emitted.
        self.assertIn('memory_anomaly', _events(cap))
        # And the failure was logged.
        self.assertTrue(log_err.called)

    def test_disabled_engines_are_skipped(self):
        cap = _Capture()
        with (
            patch.object(detectors, 'run_ioa') as ioa,
            patch.object(detectors, 'scan_memory_anomalies') as mem,
            patch.object(detectors, 'load_iocs') as iocs,
            patch.object(detectors, '_gather_connections', return_value=[]),
            patch.object(detectors.log, 'log_event'),
            patch.object(detectors.log, 'log_error'),
        ):
            detectors.run_detectors(
                _FakeCollector(), {},
                {'ioa_enabled': False, 'memscan_enabled': False, 'ioc_enabled': False},
                cap,
            )
        ioa.assert_not_called()
        mem.assert_not_called()
        iocs.assert_not_called()
        self.assertEqual(cap.records, [])

    def test_ioc_skipped_when_cache_empty(self):
        cap = _Capture()
        with (
            patch.object(detectors, 'run_ioa', return_value=[]),
            patch.object(detectors, 'count_suspicious_parent_child_pairs', return_value=0),
            patch.object(detectors, 'scan_memory_anomalies', return_value=[]),
            patch.object(detectors, 'load_iocs', return_value={}),
            patch.object(detectors, 'match_iocs') as match,
            patch.object(detectors, '_gather_connections', return_value=[]),
            patch.object(detectors.log, 'log_event'),
            patch.object(detectors.log, 'log_error'),
        ):
            detectors.run_detectors(_FakeCollector(), {}, {}, cap)
        match.assert_not_called()

    def test_collector_failure_is_defensive(self):
        cap = _Capture()

        class _Boom:
            def list_processes(self):
                raise RuntimeError('nope')

        with (
            patch.object(detectors, 'run_ioa', return_value=[]) as ioa,
            patch.object(detectors, 'count_suspicious_parent_child_pairs', return_value=0),
            patch.object(detectors, 'scan_memory_anomalies', return_value=[]),
            patch.object(detectors, 'load_iocs', return_value={}),
            patch.object(detectors, '_gather_connections', return_value=[]),
            patch.object(detectors.log, 'log_event'),
            patch.object(detectors.log, 'log_error'),
        ):
            detectors.run_detectors(_Boom(), {}, {}, cap)
        # IOA still ran with an empty process list rather than crashing.
        ioa.assert_called_once()
        args = ioa.call_args[0]
        self.assertEqual(args[0], [])


class TestGatherConnections(unittest.TestCase):
    def test_udp_with_remote_addr_included(self):
        # Finding 5: UDP sockets report status NONE (connectionless); a UDP row
        # with a populated remote address is a real outbound destination
        # (UDP C2 / DNS-tunnel beaconing) and must be gathered for IP-IOC
        # matching, not dropped.
        import psutil

        conns = [
            _FakeConn(
                status=psutil.CONN_NONE,
                raddr=('203.0.113.50', 53),
                conn_type=socket.SOCK_DGRAM,
                pid=42,
            ),
            # A UDP socket with no remote (a local listener) is NOT outbound.
            _FakeConn(
                status=psutil.CONN_NONE,
                raddr=(),
                conn_type=socket.SOCK_DGRAM,
                pid=43,
            ),
            # A TCP LISTEN socket is not outbound.
            _FakeConn(
                status=psutil.CONN_LISTEN,
                raddr=('198.51.100.1', 80),
                conn_type=socket.SOCK_STREAM,
                pid=44,
            ),
            # An ESTABLISHED TCP socket IS outbound.
            _FakeConn(
                status=psutil.CONN_ESTABLISHED,
                raddr=('198.51.100.9', 443),
                conn_type=socket.SOCK_STREAM,
                pid=45,
            ),
        ]
        with patch.object(detectors.psutil, 'net_connections', return_value=conns):
            rows = detectors._gather_connections()
        ips = {r['raddr_ip'] for r in rows}
        self.assertIn('203.0.113.50', ips)  # UDP outbound
        self.assertIn('198.51.100.9', ips)  # TCP established
        self.assertNotIn('198.51.100.1', ips)  # TCP listen dropped
        # The remote-less UDP listener produced no row.
        self.assertEqual(len(rows), 2)


class TestCollectorAttrs(unittest.TestCase):
    def test_list_processes_requests_ppid(self):
        # IOA-007 (server/db spawns shell — the only CRITICAL rule) needs ppid
        # to reconstruct lineage. Regression: the collector omitted it, so the
        # rule could never fire in production.
        captured = {}

        def _fake_iter(attrs):
            captured['attrs'] = attrs
            return []

        with patch.object(collect_base.psutil, 'process_iter', _fake_iter):
            rows = collect_base.BaseCollector().list_processes()
        self.assertEqual(rows, [])
        self.assertIn('ppid', captured['attrs'])


if __name__ == '__main__':
    unittest.main()
