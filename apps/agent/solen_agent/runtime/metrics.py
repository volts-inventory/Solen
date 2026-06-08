"""Prometheus metrics for the Solen agent.

Backed by `prometheus_client` (the canonical Python library — well-tested,
supports histograms, handles Prometheus exposition format details we'd
otherwise have to hand-write).

Public API kept stable for the runtime callers:
  - `Metrics()`                       — the metric registry holder
  - `Metrics.inc_inference(latency)`  — bumps the inference counter + observes the latency histogram
  - `Metrics.set_queue_size(n)`       — gauge for the telemetry queue depth
  - `Metrics.inc_telemetry_drop()`    — counter for backpressure drops (NEW)
  - `MetricsSampler(...)`             — background thread that samples CPU/mem
  - `MetricsServer(...)`              — HTTP exposition on /metrics

The new `solen_telemetry_drops_total` counter closes the observability gap
flagged in earlier reviews — backpressure drops were previously lost to the
on_error log only.
"""

from __future__ import annotations

import threading

import psutil
from prometheus_client import (
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
    start_http_server,
)
from prometheus_client.exposition import CONTENT_TYPE_LATEST


class Metrics:
    """Holds the Prometheus collectors. One instance per agent process."""

    def __init__(self) -> None:
        # Use a private registry so test runs don't collide with each other
        # (the default REGISTRY is a global singleton).
        self.registry = CollectorRegistry()

        self.inference_total = Counter(
            'solen_inference_total',
            'Total number of inference ticks completed.',
            registry=self.registry,
        )
        self.inference_latency = Histogram(
            'solen_inference_latency_ms',
            'Per-tick inference latency in milliseconds.',
            buckets=(1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500),
            registry=self.registry,
        )
        self.telemetry_queue_size = Gauge(
            'solen_telemetry_queue_size',
            'Current depth of the telemetry submission queue.',
            registry=self.registry,
        )
        self.telemetry_drops_total = Counter(
            'solen_telemetry_drops_total',
            'Telemetry records dropped due to a full queue (backpressure).',
            registry=self.registry,
        )
        self.telemetry_circuit_open_total = Counter(
            'solen_telemetry_circuit_open_total',
            'Number of times the telemetry circuit breaker opened.',
            registry=self.registry,
        )
        self.process_cpu_percent = Gauge(
            'solen_process_cpu_percent',
            'CPU percent reported by psutil for the host (sampled).',
            registry=self.registry,
        )
        self.process_mem_percent = Gauge(
            'solen_process_mem_percent',
            'Memory percent reported by psutil for the host (sampled).',
            registry=self.registry,
        )

    # Public API used by the runtime loop / telemetry / sampler -----------------
    def inc_inference(self, latency_ms: float) -> None:
        self.inference_total.inc()
        self.inference_latency.observe(float(latency_ms))

    def set_queue_size(self, size: int) -> None:
        self.telemetry_queue_size.set(int(size))

    def inc_telemetry_drop(self) -> None:
        self.telemetry_drops_total.inc()

    def inc_telemetry_circuit_open(self) -> None:
        self.telemetry_circuit_open_total.inc()

    def render(self) -> bytes:
        return generate_latest(self.registry)


class MetricsSampler(threading.Thread):
    """Background thread that samples host CPU/mem into the Metrics gauges."""

    def __init__(self, metrics: Metrics, sample_secs: int = 5) -> None:
        super().__init__(daemon=True, name='solen-metrics-sampler')
        self.metrics = metrics
        self.sample_secs = max(1, int(sample_secs))
        self._stop = threading.Event()

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                self.metrics.process_cpu_percent.set(float(psutil.cpu_percent(interval=None)))
                self.metrics.process_mem_percent.set(float(psutil.virtual_memory().percent))
            except Exception:
                # Sampling is best-effort; never crash the thread.
                pass
            self._stop.wait(self.sample_secs)

    def stop(self) -> None:
        self._stop.set()


class MetricsServer:
    """Exposes `metrics.render()` at /metrics over plain HTTP.

    Built on prometheus_client's `start_http_server` — battle-tested, handles
    Content-Type and the exposition format properly. The previous custom
    `BaseHTTPRequestHandler` returned `text/plain; version=0.0.4` but elided
    HELP/TYPE lines and didn't support histograms, both of which Prometheus
    actively uses.
    """

    def __init__(self, metrics: Metrics, port: int = 9464, addr: str = '127.0.0.1') -> None:
        self.metrics = metrics
        self.port = int(port)
        # Bind loopback by default so agent metrics aren't exposed to the
        # network. `start_http_server` defaults to 0.0.0.0 (all interfaces);
        # operators who genuinely want a routable endpoint can override the
        # bind address via the `metrics_http_addr` config knob.
        self.addr = str(addr or '127.0.0.1')
        self._server = None
        self._thread = None

    def start(self) -> None:
        # prometheus_client returns (server, thread) since 0.18.
        try:
            result = start_http_server(
                self.port, addr=self.addr, registry=self.metrics.registry
            )
        except TypeError:
            # Older prometheus_client returns None — fall back to that signature.
            start_http_server(self.port, addr=self.addr, registry=self.metrics.registry)
            return
        if result is not None:
            # 0.18+ returns (server, thread)
            self._server, self._thread = result

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
            except Exception:
                pass

    @property
    def content_type(self) -> str:
        return CONTENT_TYPE_LATEST
