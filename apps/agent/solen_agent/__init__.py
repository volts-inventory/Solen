__version__ = '0.4.0'

from .core import LightweightLogisticModel, extract_features, vectorize_features
from .runtime import (
    DriftMonitor,
    Metrics,
    MetricsSampler,
    MetricsServer,
    TelemetryClient,
    ensure_pinned_model,
    load_config,
    maybe_update_model,
    rollback_model,
)

__all__ = [
    '__version__',
    'LightweightLogisticModel',
    'extract_features',
    'vectorize_features',
    'load_config',
    'maybe_update_model',
    'rollback_model',
    'ensure_pinned_model',
    'Metrics',
    'MetricsSampler',
    'MetricsServer',
    'TelemetryClient',
    'DriftMonitor',
]

