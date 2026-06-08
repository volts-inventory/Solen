from __future__ import annotations

import hashlib
import platform
from typing import Any, Callable

import psutil

# Warm up psutil's per-process CPU percent cache once at import time. The
# documented psutil pattern is to call cpu_percent(interval=None) once,
# discard the result (always 0.0), and on every subsequent call get a
# meaningful percentage *since the previous call* — without blocking. The
# previous code used cpu_percent(interval=0.1), which sleeps 100ms inside
# the inference hot path; that exceeded our p95 inference budget and was
# the dominant contributor to per-tick latency.
psutil.cpu_percent(interval=None)


def sha256_string(s: str) -> str:
    return hashlib.sha256(s.encode('utf-8')).hexdigest()


def extract_features(
    collector: Any,
    budgets_ms: dict[str, float] | None = None,
    event_summary: dict[str, float] | None = None,
) -> dict[str, float]:
    # Cross-platform, minimal signals
    import time

    def timed(fn: Callable[[], Any], name: str) -> Any:
        t0 = time.time()
        v = fn()
        t1 = time.time()
        if budgets_ms and name in budgets_ms:
            # Emit simple stderr warning if exceeding budget (non-fatal)
            budget = float(budgets_ms[name])
            elapsed_ms = (t1 - t0) * 1000.0
            if elapsed_ms > budget:
                try:
                    print(f"budget_exceeded: {name} took {elapsed_ms:.2f}ms > {budget}ms", flush=True)
                except Exception:
                    pass
        return v

    proc_count = len(timed(collector.list_processes, 'list_processes'))
    suspicious_names = timed(collector.count_suspicious_process_names, 'count_suspicious_process_names')
    unsigned_bins = timed(collector.count_unsigned_binaries, 'count_unsigned_binaries')
    hidden_files = timed(collector.count_hidden_files, 'count_hidden_files')
    unusual_ports = timed(collector.count_unusual_listen_ports, 'count_unusual_listen_ports')
    kernel_anomalies = timed(collector.kernel_anomaly_score, 'kernel_anomaly_score')
    # Capability-detected features: collectors that don't implement
    # them return 0 so older bundled models keep working unchanged.
    suspicious_parent_pairs = (
        timed(collector.count_suspicious_parent_child_pairs, 'count_suspicious_parent_child_pairs')
        if hasattr(collector, 'count_suspicious_parent_child_pairs')
        else 0
    )
    persistence_count = (
        timed(collector.count_persistence_entries, 'count_persistence_entries')
        if hasattr(collector, 'count_persistence_entries')
        else 0
    )
    external_listen_ports = (
        timed(collector.count_external_listen_ports, 'count_external_listen_ports')
        if hasattr(collector, 'count_external_listen_ports')
        else 0
    )
    outbound_connections = (
        timed(collector.count_outbound_connections, 'count_outbound_connections')
        if hasattr(collector, 'count_outbound_connections')
        else 0
    )
    exec_from_unusual_path = (
        timed(collector.count_exec_from_unusual_path, 'count_exec_from_unusual_path')
        if hasattr(collector, 'count_exec_from_unusual_path')
        else 0
    )
    masquerade_count = (
        timed(collector.count_masquerade_procs, 'count_masquerade_procs')
        if hasattr(collector, 'count_masquerade_procs')
        else 0
    )
    encoded_cmdline_count = (
        timed(collector.count_encoded_cmdlines, 'count_encoded_cmdlines')
        if hasattr(collector, 'count_encoded_cmdlines')
        else 0
    )

    # Event-window summary from the between-tick event source (see
    # collect/events.py). Keys are always present, defaulting to 0.0 when no
    # event source is running — keeps `--once` and legacy callers compatible.
    events = event_summary or {}

    return {
        'proc_count': float(proc_count),
        'suspicious_names': float(suspicious_names),
        'unsigned_bins': float(unsigned_bins),
        'hidden_files': float(hidden_files),
        'unusual_ports': float(unusual_ports),
        'kernel_anomalies': float(kernel_anomalies),
        'suspicious_parent_pairs': float(suspicious_parent_pairs),
        'persistence_count': float(persistence_count),
        'external_listen_ports': float(external_listen_ports),
        'outbound_connections': float(outbound_connections),
        'exec_from_unusual_path': float(exec_from_unusual_path),
        'masquerade_count': float(masquerade_count),
        'encoded_cmdline_count': float(encoded_cmdline_count),
        'evt_exec_count': float(events.get('evt_exec_count', 0.0)),
        'evt_short_lived_count': float(events.get('evt_short_lived_count', 0.0)),
        'evt_new_outbound_count': float(events.get('evt_new_outbound_count', 0.0)),
        'os_darwin': 1.0 if platform.system().lower() == 'darwin' else 0.0,
        'os_windows': 1.0 if platform.system().lower() == 'windows' else 0.0,
        'os_linux': 1.0 if platform.system().lower() == 'linux' else 0.0,
        'uptime_hours': float(collector.uptime_hours()),
        # Non-blocking sample (warmed up at module import; see top of file).
        'avg_cpu': float(psutil.cpu_percent(interval=None)),
        'avg_mem': float(psutil.virtual_memory().percent),
    }


def vectorize_features(
    feature_names: list[str],
    features_dict: dict[str, float],
    feature_means: list[float] | None = None,
) -> list[float]:
    """Build a feature vector aligned to `feature_names`.

    DEPRECATED: prefer ``model.vectorize`` (LightweightLogisticModel.vectorize),
    which knows whether the model is standardized and fills absent features with
    the per-feature mean (standardized 0 = neutral) rather than a raw 0.0. This
    helper remains only as the ``loop.py`` fallback for model doubles that don't
    implement ``.vectorize``.

    Filling an absent feature with raw 0.0 is a footgun for a standardized model:
    its standardized contribution becomes ``(0 - mean) / std`` — a strong
    spurious signal, not the intended "missing/neutral". So when the caller
    supplies ``feature_means`` (same order/length as ``feature_names``) we mirror
    ``model.vectorize``'s mean-fill semantics for absent features; otherwise we
    fall back to 0.0 (the long-standing behaviour for non-standardized models).
    """
    vec: list[float] = []
    for i, name in enumerate(feature_names):
        if name in features_dict:
            vec.append(float(features_dict[name]))
        elif feature_means is not None and i < len(feature_means):
            vec.append(float(feature_means[i]))
        else:
            vec.append(0.0)
    return vec


