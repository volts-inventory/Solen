"""The Solen agent's main inference loop.

Extracted from `cli.py` so the CLI module is just argument parsing + dispatch
and the loop logic can be exercised in isolation.

The loop owns the lifecycle of:
  - the persistent telemetry/metrics/drift singletons (created once, reused per tick)
  - signal-handled graceful shutdown
  - the inference tick: model load → collect → infer → log/explain → heartbeat
"""

from __future__ import annotations

import json
import os
import platform
import signal
import sys
import time
from typing import Any

from .. import __version__
from ..collect.events import EventSource, build_event_source
from ..collect.ioc import load_iocs
from ..core import LightweightLogisticModel, extract_features, vectorize_features
from . import enroll as enroll_module
from . import ioc_sync as ioc_sync_module
from . import log
from . import policy as policy_module
from . import probes as probes_module
from .detectors import run_detectors
from .drift import DriftMonitor
from .fanotify import FanotifyExecGuard
from .metrics import Metrics, MetricsSampler, MetricsServer
from .paths import solen_home, state_dir
from .telemetry import TelemetryClient
from .updater import ensure_pinned_model, maybe_update_model
from .watchdog import AgentWatchdog

MIN_INTERVAL_SECS = 30


def _severity_for(label: int, proba: float) -> str:
    """Map an inference verdict to a backend severity bucket.

    Benign verdicts stay `info` so they never wake a webhook; positive
    verdicts scale with confidence so the operator — and the backend's
    severity-based machinery (webhook gating, quiet-hours, and
    response-policy `match_severity`) — get a usable gradient instead of a
    flat `info` on every alert.
    """
    if label != 1:
        return 'info'
    if proba >= 0.9:
        return 'critical'
    if proba >= 0.7:
        return 'high'
    if proba >= 0.5:
        return 'medium'
    return 'low'


def _state_dir() -> str:
    return state_dir()


def _submit_tamper(tel: TelemetryClient, record: dict[str, Any]) -> None:
    """Route a watchdog tamper signal onto the telemetry pipeline. Best-effort."""
    try:
        tel.submit(
            {
                'schema': 'v1',
                'ts': int(time.time()),
                'event': record.get('event', 'tamper'),
                'severity': 'high',
                'details': record,
            }
        )
    except Exception as e:
        log.log_error('tamper_submit_error', {'error': str(e)})


def _prevention_marks(cfg: dict[str, Any]) -> list[str]:
    """Mount points the exec guard watches. Default: root mount (watch all
    execs; the guard default-allows everything not on the blocklist)."""
    raw = cfg.get('prevention_marks')
    if isinstance(raw, str):
        marks = [m.strip() for m in raw.split(',') if m.strip()]
    elif isinstance(raw, list):
        marks = [str(m).strip() for m in raw if str(m).strip()]
    else:
        marks = []
    return marks or ['/']


def _prevention_blocklist(cfg: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Build the exec blocklist: configured path prefixes + IOC-feed sha256.

    The hashes come from the locally-cached IOC feed (`~/.solen/iocs.json`),
    so a bad hash the backend distributes is refused execution on the next
    tick. Never raises.
    """
    raw = cfg.get('prevention_paths')
    if isinstance(raw, str):
        paths = [p.strip() for p in raw.split(',') if p.strip()]
    elif isinstance(raw, list):
        paths = [str(p).strip() for p in raw if str(p).strip()]
    else:
        paths = []
    hashes: list[str] = []
    try:
        iocs = load_iocs()
        # Only the operator-promoted `enforce` subset drives exec BLOCKING —
        # never the full detection set. So importing an external feed (which
        # lands enforce=False) lights up detection but cannot block execution
        # until a human promotes the indicator. Older feeds without an
        # `enforce` section therefore block nothing by hash, which is the safe
        # default.
        enforce = iocs.get('enforce') if isinstance(iocs, dict) else None
        sha = enforce.get('sha256') if isinstance(enforce, dict) else None
        if isinstance(sha, (list, set, frozenset)):
            hashes = [str(h) for h in sha]
    except Exception:
        hashes = []
    return paths, hashes


def _resource_path(relative_path: str) -> str:
    """Resolve a bundled resource path for both source and PyInstaller onefile."""
    base = getattr(sys, '_MEIPASS', None)
    if base:
        return os.path.join(base, relative_path)
    # Fallback to repo layout: parent of `runtime/` is the package root
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
    return os.path.join(base, relative_path)


def _write_model_version_record(version_source: str, path_used: str) -> None:
    try:
        info_path = os.path.join(_state_dir(), 'model_version.json')
        rec = {'ts': int(time.time()), 'source': version_source, 'path': path_used}
        with open(info_path, 'w') as f:
            json.dump(rec, f)
    except OSError as e:
        log.log_error('model_version_record_error', {'error': str(e)})


def load_model() -> tuple[LightweightLogisticModel, str]:
    """Load the active model, falling back to the bundled weights.

    Returns the loaded model AND the source it was actually loaded from
    ('active' or 'bundled'). Callers must use this returned source for the
    inference record rather than re-statting model.json, which could
    disagree if an update/rollback swapped the file mid-tick (Finding 9).
    """
    state = _state_dir()
    active_path = os.path.join(state, 'model.json')
    bundled = _resource_path(os.path.join('models', 'weights.json'))

    if os.path.isfile(active_path):
        try:
            model = LightweightLogisticModel.load_json(active_path)
        except (OSError, json.JSONDecodeError, ValueError) as e:
            log.log_error('model_active_load_error', {'error': str(e)})
        else:
            _write_model_version_record('active', active_path)
            return model, 'active'
    _write_model_version_record('bundled', bundled)
    return LightweightLogisticModel.load_json(bundled), 'bundled'


def build_collector() -> Any:
    sysname = platform.system().lower()
    if sysname == 'darwin':
        from ..collect.macos import MacOSCollector

        return MacOSCollector()
    if sysname == 'windows':
        from ..collect.windows import WindowsCollector

        return WindowsCollector()
    from ..collect.linux import LinuxCollector

    return LinuxCollector()


def run_once(
    no_update: bool,
    cfg: dict[str, Any] | None = None,
    tel: TelemetryClient | None = None,
    metrics: Metrics | None = None,
    drift: DriftMonitor | None = None,
    event_source: EventSource | None = None,
) -> None:
    own_tel = False
    if tel is None:
        tel = TelemetryClient(cfg or {}, on_error=log.log_error)
        own_tel = True

    if not no_update:
        try:
            if not ensure_pinned_model(cfg=cfg, on_error=log.log_error):
                print(json.dumps({'error': 'pinned_model_not_available'}))
                return
            maybe_update_model(cfg=cfg, on_error=log.log_error)
        except Exception as e:
            log.log_error('update_exception', {'error': str(e)})

    # Drain the between-tick event window (short-lived processes, new outbound
    # destinations) into the feature summary. Falls back cleanly to no events
    # when no source is running (the `--once` path and legacy callers).
    event_summary: dict[str, Any] | None = None
    if event_source is not None and event_source.is_available():
        try:
            event_summary = event_source.drain_window()
        except Exception as e:
            log.log_error('event_drain_error', {'error': str(e)})
            event_summary = None
    elif cfg and cfg.get('events_enabled') and (
        event_source is None or not event_source.is_available()
    ):
        # Events were requested but no source is active — degrade to polling
        # and surface the capability gap once per tick.
        log.log_event({'event': 'event_source_unavailable', 'reason': 'not_available'})

    t0 = time.time()
    model, model_source = load_model()
    collector = build_collector()
    features = extract_features(collector, event_summary=event_summary)
    # Use the model-aware vectorizer so a feature the extractor doesn't emit is
    # filled with the model's mean (standardized 0 = neutral) rather than raw
    # 0.0, which for a standardized model would be a strong spurious signal
    # (Finding 13). Fall back to the plain vectorizer for model doubles that
    # don't implement `vectorize`.
    if hasattr(model, 'vectorize'):
        vector = model.vectorize(features)
    else:
        # Model double without `.vectorize`: mirror its mean-fill semantics when
        # it exposes feature_means (standardized double), else fall back to 0.0.
        vector = vectorize_features(
            model.feature_names, features, getattr(model, 'feature_means', None)
        )
    proba = model.predict_proba(vector)
    label = model.predict_label(vector)
    explain = model.explain_top(features, top_k=3)
    t1 = time.time()

    record = {
        'event': 'inference',
        'proba': proba,
        'label': int(label),
        'features': features,
        'explain': [{'name': n, 'value': v, 'weight': w, 'impact': s} for s, n, v, w in explain],
        # Use the source load_model() actually loaded from, not a fresh
        # re-stat of model.json (which could disagree if an update/rollback
        # swapped the file mid-tick) — Finding 9.
        'model_source': model_source,
    }

    print(json.dumps({'proba': proba, 'label': int(label), 'explain': record['explain']}, indent=2))
    log.log_event(record)

    try:
        tel.submit(
            {
                'schema': 'v1',
                'ts': int(time.time()),
                'event': 'inference',
                'severity': _severity_for(int(label), proba),
                'proba': proba,
                'label': int(label),
                # Ship the drivers + features so the backend's per-alert
                # detail, and response-policy `match_driver`, see what drove
                # the verdict instead of an opaque proba. PII under these
                # keys is handled by the telemetry pipeline's redaction.
                'explain': record['explain'],
                'features': features,
            }
        )
    except Exception as e:
        log.log_error('telemetry_submit_error', {'error': str(e)})

    if metrics is not None:
        try:
            metrics.inc_inference(latency_ms=(t1 - t0) * 1000.0)
        except Exception as e:
            log.log_error('metrics_update_error', {'error': str(e)})
        # Sample the telemetry backlog (in-memory queue + durable disk rows)
        # into the queue-depth gauge so backpressure / queue growth is
        # visible. Best-effort; never raises into the tick.
        try:
            metrics.set_queue_size(tel.queue_depth())
        except Exception as e:
            log.log_error('queue_size_sample_error', {'error': str(e)})

    if drift is not None:
        try:
            alerts = drift.observe(features)
            if alerts:
                log.log_event({'event': 'drift_alert', 'alerts': alerts})
                # Drift alerts are first-class events on the control plane
                # too — they get routed through the same telemetry pipeline
                # so the durable queue + backend exporter pick them up.
                try:
                    tel.submit({
                        'schema': 'v1',
                        'ts': int(time.time()),
                        'event': 'drift_alert',
                        'severity': 'high',
                        'features': features,
                        'alerts': alerts,
                    })
                except Exception as e:
                    log.log_error('drift_alert_submit_error', {'error': str(e)})
        except Exception as e:
            log.log_error('drift_observe_error', {'error': str(e)})

    # EDR detection engines (IOA rules, memory-anomaly scanner, IOC matcher).
    # These are separate detectors — each finding is emitted as its own alert
    # event through the same telemetry pipeline as the drift detector. Reuses
    # the already-built collector and the already-drained event window; never
    # raises into the loop.
    try:
        run_detectors(collector, event_summary or {}, cfg or {}, tel.submit)
    except Exception as e:
        log.log_error('detectors_exception', {'error': str(e)})

    # Best-effort policy poll. Always returns *some* policy so the
    # next tick can consult it without a None check.
    try:
        policy_module.fetch_policy()
    except Exception as e:
        log.log_error('policy_fetch_exception', {'error': str(e)})

    # Best-effort IOC-feed sync. Pulls the backend threat-intel feed into
    # `~/.solen/iocs.json` (the file the IOC matcher reads next tick). Gated
    # on `ioc_enabled`; no backend / not enrolled is a clean no-op and any
    # error is swallowed so the tick never breaks.
    if (cfg or {}).get('ioc_enabled', True):
        try:
            ioc_sync_module.sync_iocs()
        except Exception as e:
            log.log_error('ioc_sync_exception', {'error': str(e)})

    # Drain any operator-issued live-inspection probes. Best-effort:
    # network or handler failures are reported via the result endpoint
    # and never raise into the inference loop.
    try:
        probes_module.drain_pending()
    except Exception as e:
        log.log_error('probe_drain_exception', {'error': str(e)})

    if own_tel:
        try:
            tel.stop()
        except Exception as e:
            log.log_error('telemetry_stop_error', {'error': str(e)})


def _check_disk_queue_depth() -> dict[str, Any]:
    """Read the durable queue depth without holding the file open."""
    try:
        from .disk_queue import DurableQueue
    except ImportError as e:
        return {'ok': False, 'error': f'import_error:{e}'}

    db_path = os.path.join(_state_dir(), 'queue.db')
    if not os.path.isfile(db_path):
        return {'ok': True, 'depth': 0, 'present': False}
    try:
        q = DurableQueue(db_path)
        try:
            depth = q.count()
        finally:
            q.close()
    except Exception as e:
        return {'ok': False, 'error': str(e)}
    return {'ok': True, 'depth': depth, 'present': True}


def _check_backend_reachable() -> dict[str, Any]:
    """Ping the backend's `/healthz` if `SOLEN_BACKEND_URL` is configured."""
    backend = os.environ.get('SOLEN_BACKEND_URL')
    if not backend:
        return {'ok': True, 'configured': False}
    try:
        import requests  # local import keeps the cost off the cold path

        r = requests.get(backend.rstrip('/') + '/healthz', timeout=2)
    except Exception as e:
        return {'ok': False, 'configured': True, 'error': str(e)}
    return {'ok': r.status_code // 100 == 2, 'configured': True, 'status': r.status_code}


def run_health_check(detailed: bool = False) -> bool | dict[str, Any]:
    """Verify model loads, state dir is writable, log dir is writable.

    When `detailed=True` returns a dict describing each sub-check
    (`model`, `state_dir`, `log_dir`, `disk_queue`, `backend`) so the
    CLI can print a richer probe. The boolean return form is kept for
    callers that only care about overall status.
    """
    checks: dict[str, Any] = {}
    overall = True
    try:
        _ = load_model()
        checks['model'] = {'ok': True}
    except Exception as e:
        checks['model'] = {'ok': False, 'error': str(e)}
        log.log_error('health_check_error', {'error': str(e)})
        overall = False

    try:
        _ = _state_dir()
        checks['state_dir'] = {'ok': True}
    except Exception as e:
        checks['state_dir'] = {'ok': False, 'error': str(e)}
        overall = False

    try:
        log_dir = solen_home()
        tmp = os.path.join(log_dir, '.health.tmp')
        # Create owner-only and exclusive, matching the rest of the hardened
        # state dir (a plain open() would use the umask, typically 0644).
        try:
            os.remove(tmp)
        except OSError:
            pass
        fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, b'ok')
        finally:
            os.close(fd)
        try:
            os.remove(tmp)
        except OSError:
            pass
        checks['log_dir'] = {'ok': True}
    except Exception as e:
        checks['log_dir'] = {'ok': False, 'error': str(e)}
        overall = False

    queue_check = _check_disk_queue_depth()
    checks['disk_queue'] = queue_check
    if not queue_check.get('ok'):
        overall = False

    backend_check = _check_backend_reachable()
    checks['backend'] = backend_check
    # An unreachable backend degrades health but the configured-but-absent
    # case is operator-controlled, so we still surface it as failure.
    if not backend_check.get('ok'):
        overall = False

    if overall:
        log.log_event({'event': 'health_ok'})
    else:
        log.log_error('health_check_error', {'checks': checks})

    if detailed:
        return {'ok': overall, 'checks': checks}
    return overall


def run_loop(interval_secs: int, no_update: bool, cfg: dict[str, Any]) -> None:
    """Run the inference tick on a schedule until SIGINT/SIGTERM."""
    stop: dict[str, Any] = {'flag': False, 'reason': None}

    def _set_stop(signum: int, _frame: Any) -> None:
        stop['flag'] = True
        stop['reason'] = f'signal:{signum}'

    try:
        signal.signal(signal.SIGINT, _set_stop)
        signal.signal(signal.SIGTERM, _set_stop)
    except (ValueError, OSError) as e:
        # Setting signal handlers fails on non-main threads; surface but continue.
        log.log_error('signal_install_error', {'error': str(e)})

    metrics = Metrics()
    tel = TelemetryClient(cfg, on_error=log.log_error, metrics=metrics)
    sampler: MetricsSampler | None = None
    server: MetricsServer | None = None
    if cfg.get('metrics_enabled'):
        sampler = MetricsSampler(metrics, sample_secs=int(cfg.get('metrics_sample_secs', 5)))
        sampler.start()
        if cfg.get('metrics_http_enabled'):
            try:
                server = MetricsServer(
                    metrics,
                    port=int(cfg.get('metrics_http_port', 9464)),
                    addr=str(cfg.get('metrics_http_addr', '127.0.0.1')),
                )
                server.start()
            except OSError as e:
                log.log_error('metrics_server_start_error', {'error': str(e)})

    drift = (
        DriftMonitor(
            window=int(cfg.get('drift_window', 200)),
            z_threshold=float(cfg.get('drift_z_threshold', 4.0)),
            alert=None,
        )
        if cfg.get('drift_enabled')
        else None
    )

    interval = max(MIN_INTERVAL_SECS, int(interval_secs))

    # Build and start the between-tick event source. Degrades cleanly to a
    # NullEventSource (the run_once path then defaults the evt_* features to
    # 0.0, i.e. today's polling behaviour) when events are disabled or no
    # source can start. The sampler must poll faster than the tick interval to
    # catch short-lived activity, so its sample period is clamped below it.
    sample_secs = float(cfg.get('events_sample_secs', 5) or 5)
    if sample_secs >= interval:
        sample_secs = max(0.5, interval / 2.0)
    event_cfg = dict(cfg)
    event_cfg['events_sample_secs'] = sample_secs
    event_source: EventSource = build_event_source(event_cfg)
    try:
        event_source.start()
    except Exception as e:
        log.log_error('event_source_start_error', {'error': str(e)})
        event_source = build_event_source(None)  # NullEventSource fallback

    # Userspace tamper-detection watchdog (detects, never prevents). Default-on;
    # never fatal — a start failure degrades to "no watchdog", not a crash.
    watchdog: AgentWatchdog | None = None
    if cfg.get('watchdog_enabled', True):
        try:
            watchdog = AgentWatchdog(on_signal=lambda rec: _submit_tamper(tel, rec))
            watchdog.start()
        except Exception as e:
            log.log_error('watchdog_start_error', {'error': str(e)})
            watchdog = None

    # Real synchronous exec prevention (Linux fanotify). HIGH-RISK, so OPT-IN
    # (SOLEN_PREVENTION_ENABLED, default off). Blocks execve of blocklisted
    # paths + IOC-feed sha256 hashes before the binary runs; fails open and
    # degrades to detection-only when fanotify/CAP_SYS_ADMIN isn't available.
    guard: FanotifyExecGuard | None = None
    if cfg.get('prevention_enabled') and platform.system().lower() == 'linux':
        try:
            marks = _prevention_marks(cfg)
            guard = FanotifyExecGuard(
                marks=marks,
                on_block=lambda rec: _submit_tamper(tel, rec),
                # Opt-in fail-CLOSED for oversized/unhashable execs while an
                # enforce blocklist is active (default fail-open + observable).
                deny_unhashable=bool(cfg.get('prevention_deny_unhashable')),
            )
            paths, hashes = _prevention_blocklist(cfg)
            guard.set_blocklist(paths, hashes)
            guard.start()
        except Exception as e:
            log.log_error('prevention_start_error', {'error': str(e)})
            guard = None

    while not stop['flag']:
        try:
            run_once(no_update, cfg, tel, metrics, drift, event_source)
            enroll_module.heartbeat_if_enrolled(__version__)
            # Refresh the prevention blocklist from the freshly-synced IOC feed
            # so a newly-distributed bad hash starts blocking on the next tick.
            if guard is not None and guard.is_available():
                try:
                    paths, hashes = _prevention_blocklist(cfg)
                    guard.set_blocklist(paths, hashes)
                except Exception as e:
                    log.log_error('prevention_refresh_error', {'error': str(e)})
        except Exception as e:
            print('run error:', e, file=sys.stderr)
            log.log_error('runtime_exception', {'error': str(e)})

        end_at = time.time() + interval
        while time.time() < end_at:
            if stop['flag']:
                break
            time.sleep(0.5)

    log.log_event({'event': 'shutdown', 'reason': stop.get('reason') or 'signal'})
    # Stop the signal PRODUCERS (watchdog, guard, event_source, sampler) BEFORE
    # the telemetry client (`tel`): tel.stop() does a final drain, so any
    # producer still running could emit a last `tamper_*` / `prevention_block`
    # record after that drain and submit it to a stopped client, silently losing
    # it. Draining tel last guarantees no producer can submit afterwards. Server
    # is a passive consumer/endpoint, so its order relative to tel is immaterial.
    for stop_target in (watchdog, guard, event_source, sampler, tel, server):
        if stop_target is None:
            continue
        try:
            stop_target.stop()
        except Exception as e:
            log.log_error('shutdown_stop_error', {'error': str(e)})
