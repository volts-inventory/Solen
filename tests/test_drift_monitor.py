"""Finding 11: drift monitor hardening — larger warmup, min-std floor, bounded
key cardinality (allowlist), and baseline freeze while alerting."""

from __future__ import annotations

from apps.agent.solen_agent.runtime.drift import (
    DRIFT_FEATURE_KEYS,
    DriftMonitor,
)


def test_off_allowlist_keys_are_not_tracked():
    dm = DriftMonitor()
    for _ in range(50):
        dm.observe({'totally_unknown_feature': 1.0})
    assert 'totally_unknown_feature' not in dm.buffers


def test_warmup_requires_more_than_five_samples():
    dm = DriftMonitor(z_threshold=3.0)
    feat = next(iter(DRIFT_FEATURE_KEYS))
    # Feed 6 stable samples then a spike: with the old warmup (5) this fired;
    # with warmup=30 it must NOT yet (too few samples to baseline).
    for _ in range(6):
        dm.observe({feat: 1.0})
    alerts = dm.observe({feat: 1000.0})
    assert alerts == []


def test_min_std_floor_prevents_spurious_zero_variance_alerts():
    # A constant feature (std == 0) must not be self-masked: with the floor a
    # genuine deviation still produces a finite, meaningful z and alerts.
    dm = DriftMonitor(z_threshold=3.0, warmup=30)
    feat = next(iter(DRIFT_FEATURE_KEYS))
    for _ in range(40):
        dm.observe({feat: 5.0})  # perfectly constant baseline
    alerts = dm.observe({feat: 99.0})
    assert alerts and alerts[0]['feature'] == feat


def test_baseline_frozen_while_alerting():
    # A sustained shift must keep alerting rather than absorbing itself into the
    # rolling mean (self-masking).
    dm = DriftMonitor(z_threshold=3.0, warmup=30)
    feat = next(iter(DRIFT_FEATURE_KEYS))
    for _ in range(40):
        dm.observe({feat: 1.0})
    # Sustained anomalous value across several ticks.
    fired = 0
    for _ in range(5):
        if dm.observe({feat: 50.0}):
            fired += 1
    # Without the freeze the mean would creep toward 50 and stop alerting; with
    # it, every sustained tick keeps alerting.
    assert fired == 5


def test_sustained_shift_rebaselines_after_max_frozen_ticks():
    # A LEGITIMATE permanent regime change must eventually be accepted as the
    # new normal instead of alerting forever. After max_frozen_ticks consecutive
    # alerts the monitor re-baselines (folds the value, clears the latch) and
    # marks the final alert with 'rebaselined'.
    dm = DriftMonitor(z_threshold=3.0, warmup=30, max_frozen_ticks=5)
    feat = next(iter(DRIFT_FEATURE_KEYS))
    for _ in range(40):
        dm.observe({feat: 1.0})
    last = []
    for _ in range(5):
        last = dm.observe({feat: 50.0})
    # The 5th sustained alert triggers re-baseline.
    assert last and last[0].get('rebaselined') is True
    assert feat not in dm._alerting
    # The new level is now in the buffer, so the value is folding again.
    assert 50.0 in dm.buffers[feat]


def test_rebaseline_eventually_silences_a_permanent_shift():
    # After re-baselining starts, the rolling window converges to the new level
    # and the feature stops alerting (the new normal).
    dm = DriftMonitor(z_threshold=3.0, warmup=30, max_frozen_ticks=5)
    feat = next(iter(DRIFT_FEATURE_KEYS))
    for _ in range(40):
        dm.observe({feat: 1.0})
    fired = 0
    for _ in range(400):
        if dm.observe({feat: 50.0}):
            fired += 1
    # It alerts during the transition then goes quiet once re-baselined; it must
    # not alert on every single one of the 400 sustained ticks.
    assert 0 < fired < 400


def test_transient_spike_does_not_rebaseline():
    # A single spike that returns to baseline must NOT re-baseline; the latch
    # resets and the original baseline is preserved.
    dm = DriftMonitor(z_threshold=3.0, warmup=30, max_frozen_ticks=5)
    feat = next(iter(DRIFT_FEATURE_KEYS))
    for _ in range(40):
        dm.observe({feat: 1.0})
    dm.observe({feat: 50.0})  # one anomalous tick
    dm.observe({feat: 1.0})   # back to normal — clears the frozen counter
    assert dm._frozen_ticks[feat] == 0
    assert 50.0 not in dm.buffers[feat]
