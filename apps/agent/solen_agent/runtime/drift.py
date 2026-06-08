import collections
import math
import time

# Allowlist of feature keys the drift monitor tracks. Bounding the key
# cardinality stops an attacker-influenceable / buggy feature source from
# spawning unbounded per-key buffers (a slow memory-exhaustion vector). Mirrors
# the keys produced by `core.features.extract_features`.
DRIFT_FEATURE_KEYS: frozenset[str] = frozenset({
    'proc_count', 'suspicious_names', 'unsigned_bins', 'hidden_files',
    'unusual_ports', 'kernel_anomalies', 'suspicious_parent_pairs',
    'persistence_count', 'external_listen_ports', 'outbound_connections',
    'exec_from_unusual_path', 'masquerade_count', 'encoded_cmdline_count',
    'evt_exec_count', 'evt_short_lived_count', 'evt_new_outbound_count',
    'os_darwin', 'os_windows', 'os_linux', 'uptime_hours', 'avg_cpu', 'avg_mem',
})

# Minimum samples before any z-score is computed. The old value (5) produced
# spurious z-scores from a tiny, noisy baseline and let a slow sustained shift
# silently become the new "normal". 30 is the usual rule-of-thumb floor for a
# stable mean/std estimate.
_MIN_WARMUP = 30

# Floor on the standard deviation used in the z-score denominator. Without it, a
# near-constant feature has std≈0, so any deviation yields a huge z and a flood
# of false positives; conversely a literal-zero std self-masks (z forced to 0)
# so a sustained drift is never flagged. The floor gives a stable, meaningful
# denominator for low-variance features.
_MIN_STD = 1e-6

# How many consecutive alerting ticks a feature may stay frozen before we accept
# the new level as the normal and resume folding values (re-baseline). The freeze
# stops a TRANSIENT spike from self-absorbing into the mean; but a LEGITIMATE
# permanent regime change (a new normal) would otherwise alert forever and never
# re-baseline. After this many sustained alerts we let the value back into the
# buffer so the rolling window drifts to the new level.
_MAX_FROZEN_TICKS = 60


class DriftMonitor:
    def __init__(self, window=200, z_threshold=4.0, alert=None,
                 allowed_keys=None, warmup=_MIN_WARMUP,
                 max_frozen_ticks=_MAX_FROZEN_TICKS):
        self.window = int(window)
        self.z_threshold = float(z_threshold)
        self.alert = alert
        self.warmup = max(2, int(warmup))
        self.max_frozen_ticks = max(1, int(max_frozen_ticks))
        # Only track allowlisted keys (bounded cardinality). None → defaults.
        self.allowed_keys = (
            frozenset(allowed_keys) if allowed_keys is not None
            else DRIFT_FEATURE_KEYS
        )
        self.buffers = collections.defaultdict(
            lambda: collections.deque(maxlen=self.window)
        )
        # Features currently in an alerting state. While alerting we FREEZE the
        # baseline (stop appending the anomalous values) so a sustained drift
        # can't quietly absorb itself into the rolling mean and self-mask.
        self._alerting: set[str] = set()
        # Per-feature count of consecutive frozen/alerting ticks. Once it crosses
        # max_frozen_ticks we accept the new level and resume folding (re-baseline).
        self._frozen_ticks: dict[str, int] = collections.defaultdict(int)

    def observe(self, features):
        ts = int(time.time())
        alerts = []
        for name, val in features.items():
            # Bound key cardinality: ignore anything off the allowlist so a
            # rogue/buggy feature source can't grow the buffer map without end.
            if name not in self.allowed_keys:
                continue
            try:
                x = float(val)
            except Exception:
                continue
            buf = self.buffers[name]
            alerted = False
            if len(buf) >= self.warmup:
                mean = sum(buf) / len(buf)
                var = sum((v - mean) ** 2 for v in buf) / max(1, (len(buf) - 1))
                std = math.sqrt(var)
                # Floor the std so a near-constant feature doesn't produce a
                # spurious huge z, and a zero-variance feature isn't masked.
                std = max(std, _MIN_STD)
                z = abs((x - mean) / std)
                if z >= self.z_threshold:
                    alerted = True
                    alerts.append({
                        'ts': ts, 'feature': name, 'value': x,
                        'mean': mean, 'std': std, 'z': z,
                    })
            # Freeze the baseline while a feature is alerting: don't fold the
            # anomalous sample into the rolling window, so a persistent shift
            # keeps alerting instead of becoming the new normal. Clear the latch
            # once the feature returns to baseline.
            if alerted:
                self._alerting.add(name)
                self._frozen_ticks[name] += 1
                # Escape hatch: a SUSTAINED shift (max_frozen_ticks consecutive
                # alerts) is a legitimate new normal, not a transient spike. Stop
                # freezing — fold the value so the window re-baselines — and emit
                # a single re-baseline note alongside this last alert.
                if self._frozen_ticks[name] >= self.max_frozen_ticks:
                    buf.append(x)
                    self._alerting.discard(name)
                    self._frozen_ticks[name] = 0
                    alerts[-1]['rebaselined'] = True
            else:
                if name in self._alerting:
                    self._alerting.discard(name)
                self._frozen_ticks[name] = 0
                buf.append(x)

        if alerts and self.alert:
            try:
                self.alert(alerts)
            except Exception:
                pass
        return alerts
