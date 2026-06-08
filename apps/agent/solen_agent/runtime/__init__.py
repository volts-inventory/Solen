"""Solen agent runtime package.

Submodules (`enroll`, `log`) are intentionally NOT re-exported here so that
`from solen_agent.runtime import enroll` and `from solen_agent.runtime import log`
resolve to the modules. Use:

    from solen_agent.runtime import enroll as enroll_module
    enroll_module.enroll(...)

instead of importing function names from the package level.
"""

from .config import load_config
from .drift import DriftMonitor
from .loop import run_health_check, run_loop, run_once
from .metrics import Metrics, MetricsSampler, MetricsServer
from .telemetry import TelemetryClient
from .updater import ensure_pinned_model, maybe_update_model, rollback_model

__all__ = [
    'DriftMonitor',
    'Metrics',
    'MetricsSampler',
    'MetricsServer',
    'TelemetryClient',
    'ensure_pinned_model',
    'load_config',
    'maybe_update_model',
    'rollback_model',
    'run_health_check',
    'run_loop',
    'run_once',
]
