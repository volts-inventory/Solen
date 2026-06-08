"""Detector orchestration — runs the EDR-style detection engines per tick.

These engines (IOA rules, memory-anomaly scanner, IOC matcher) are *separate*
detection engines, like the drift detector — not model features. The loop
calls `run_detectors(...)` once per tick; each finding is emitted as its own
alert event through the existing telemetry pipeline (`submit_fn`), mirroring
how the drift detector submits.

`run_detectors`:

  * gathers the process table and an outbound-connection snapshot **once**,
    then hands that data to each engine (so the engines stay pure / unit
    testable — no psutil inside the rules);
  * gates each engine on its config knob (`ioa_enabled`, `memscan_enabled`,
    `ioc_enabled`, all default-on);
  * for every finding calls `submit_fn(record)` with a telemetry dict whose
    ``event`` is one of ``ioa`` | ``ioc`` | ``memory_anomaly`` and which
    carries the finding's MITRE tags + evidence;
  * also `log.log_event`s each finding;
  * is best-effort — a single engine raising is logged and never breaks the
    others or the loop.
"""

from __future__ import annotations

import socket
import time
from typing import Any, Callable

import psutil

from ..collect.ioa import run_ioa
from ..collect.ioc import load_iocs, match_iocs
from ..collect.memscan import scan_memory_anomalies
from ..collect.process_tree import count_suspicious_parent_child_pairs
from . import log

# Connection states we treat as an active outbound destination.
_OUTBOUND_STATES = frozenset({psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT})

# Bound the connection snapshot so a host with a huge socket table can't blow
# the per-tick budget.
_MAX_CONNS = 4000


def _is_outbound(conn: Any) -> bool:
    """Whether a connection row counts as an outbound destination for IOC matching.

    Two cases:

      * **TCP** (``SOCK_STREAM``): only ESTABLISHED / SYN_SENT — an active or
        in-progress outbound channel.
      * **UDP** (``SOCK_DGRAM``): connectionless, so psutil reports status
        ``NONE``; a UDP socket with a populated remote address is a real
        outbound destination (C2 beaconing / DNS-tunnel C2 commonly rides
        UDP), so include it. Without this, IP IOCs never match UDP C2.
    """
    if getattr(conn, 'type', None) == socket.SOCK_DGRAM:
        # UDP: a populated raddr is the destination; status is NONE.
        return bool(conn.raddr)
    return conn.status in _OUTBOUND_STATES


def _gather_connections() -> list[dict[str, Any]]:
    """Snapshot active outbound connections as plain rows. Never raises.

    Each row: ``{'raddr_ip', 'raddr_port', 'pid'}``. Covers active outbound
    TCP (ESTABLISHED / SYN_SENT) and UDP sockets with a populated remote
    address (connectionless C2). Best-effort: a permissions-restricted host
    yields an empty list rather than an error.
    """
    rows: list[dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind='inet')
    except Exception:
        return rows
    for conn in conns:
        if len(rows) >= _MAX_CONNS:
            break
        try:
            if not _is_outbound(conn):
                continue
            raddr = conn.raddr
            if not raddr:
                continue
            ip = raddr[0]
            if not ip:
                continue
            rows.append(
                {
                    'raddr_ip': str(ip),
                    'raddr_port': int(raddr[1]) if len(raddr) > 1 else 0,
                    'pid': conn.pid,
                }
            )
        except Exception:
            continue
    return rows


def _submit_and_log(
    submit_fn: Callable[[dict[str, Any]], Any],
    record: dict[str, Any],
) -> None:
    """Emit one finding as both a telemetry event and a log line. Defensive."""
    try:
        log.log_event(dict(record))
    except Exception as e:
        log.log_error('detector_log_error', {'error': str(e)})
    try:
        submit_fn(record)
    except Exception as e:
        log.log_error('detector_submit_error', {'error': str(e)})


def _run_ioa_engine(
    processes: list[dict[str, Any]],
    event_summary: dict[str, Any],
    submit_fn: Callable[[dict[str, Any]], Any],
) -> None:
    try:
        pairs = count_suspicious_parent_child_pairs()
    except Exception:
        pairs = 0
    findings = run_ioa(processes, pairs, event_summary)
    now = int(time.time())
    for f in findings:
        _submit_and_log(
            submit_fn,
            {
                'schema': 'v1',
                'ts': now,
                'event': 'ioa',
                'severity': f.severity,
                'rule_id': f.rule_id,
                'name': f.name,
                'mitre_technique': f.mitre_technique,
                'mitre_tactic': f.mitre_tactic,
                'evidence': f.evidence,
            },
        )


def _run_memscan_engine(
    submit_fn: Callable[[dict[str, Any]], Any],
) -> None:
    rows = scan_memory_anomalies()
    now = int(time.time())
    for row in rows:
        _submit_and_log(
            submit_fn,
            {
                'schema': 'v1',
                'ts': now,
                'event': 'memory_anomaly',
                'severity': 'high',
                'mitre_technique': row.get('mitre', 'T1055'),
                'mitre_tactic': 'Defense Evasion',
                'anomaly': row.get('anomaly'),
                'evidence': {
                    'pid': row.get('pid'),
                    'name': row.get('name'),
                    'region': row.get('region'),
                    'path': row.get('path'),
                },
            },
        )


def _run_ioc_engine(
    processes: list[dict[str, Any]],
    connections: list[dict[str, Any]],
    submit_fn: Callable[[dict[str, Any]], Any],
) -> None:
    iocs = load_iocs()
    if not iocs:
        return
    findings = match_iocs(processes, connections, iocs)
    now = int(time.time())
    for f in findings:
        _submit_and_log(
            submit_fn,
            {
                'schema': 'v1',
                'ts': now,
                'event': 'ioc',
                'severity': f.get('severity', 'high'),
                'indicator_type': f.get('indicator_type'),
                'indicator': f.get('value'),
                'mitre_technique': f.get('mitre'),
                'mitre_tactic': 'Command and Control',
                'evidence': {k: v for k, v in f.items() if k not in ('severity',)},
            },
        )


def run_detectors(
    collector: Any,
    event_summary: dict[str, Any],
    cfg: dict[str, Any],
    submit_fn: Callable[[dict[str, Any]], Any],
) -> None:
    """Run the EDR detection engines and emit each finding via `submit_fn`.

    Best-effort: gathers the process table + connection snapshot once, runs
    each enabled engine, and never raises into the loop. A single engine that
    raises is logged (`detector_engine_error`) and does not stop the others.
    """
    cfg = cfg or {}
    event_summary = event_summary or {}

    try:
        processes = collector.list_processes()
    except Exception as e:
        log.log_error('detector_list_processes_error', {'error': str(e)})
        processes = []
    connections = _gather_connections()

    # IOA rules engine (default-on).
    if cfg.get('ioa_enabled', True):
        try:
            _run_ioa_engine(processes, event_summary, submit_fn)
        except Exception as e:
            log.log_error('detector_engine_error', {'engine': 'ioa', 'error': str(e)})

    # Memory-anomaly scanner (default-on; no-op off Linux).
    if cfg.get('memscan_enabled', True):
        try:
            _run_memscan_engine(submit_fn)
        except Exception as e:
            log.log_error('detector_engine_error', {'engine': 'memscan', 'error': str(e)})

    # IOC matcher (default-on; no-op when the cache is absent).
    if cfg.get('ioc_enabled', True):
        try:
            _run_ioc_engine(processes, connections, submit_fn)
        except Exception as e:
            log.log_error('detector_engine_error', {'engine': 'ioc', 'error': str(e)})


__all__ = ['run_detectors']
