"""Tests for the trainer's threshold calibration (training/train.py).

Finding 19: candidate thresholds must be constrained away from the degenerate
extremes, and the unreachable-target fallback must be a score-distribution
quantile rather than a constant 0.5.
"""

from __future__ import annotations

from training.train import _quantile_fallback, calibrate_threshold


def test_threshold_never_degenerate_at_extremes():
    # A clean separation: positives score ~0.9, negatives ~0.1. The chosen
    # threshold must land in the interior band, not at 0.0 / 1.0.
    probs = [0.95, 0.92, 0.9, 0.88, 0.12, 0.1, 0.08, 0.05]
    y = [1, 1, 1, 1, 0, 0, 0, 0]
    t = calibrate_threshold(probs, y, target_precision=0.9)
    assert 0.05 <= t <= 0.95


def test_unreachable_target_uses_quantile_not_half():
    # Precision target is impossible (labels are pure noise), so the function
    # falls back. The fallback must reflect the score distribution, not a
    # hard-coded 0.5.
    probs = [0.2, 0.21, 0.22, 0.23, 0.24, 0.25]
    y = [0, 1, 0, 1, 0, 1]
    t = calibrate_threshold(probs, y, target_precision=0.999)
    assert t != 0.5
    assert 0.05 <= t <= 0.95


def test_all_scores_at_extremes_falls_back_to_quantile():
    # Every score is degenerate (0 or 1) so there are no interior candidates.
    probs = [0.0, 0.0, 1.0, 1.0]
    y = [0, 0, 1, 1]
    t = calibrate_threshold(probs, y)
    assert 0.05 <= t <= 0.95


def test_quantile_fallback_clamps_and_handles_empty():
    assert _quantile_fallback([]) == 0.5
    # 90th-percentile of a tight cluster, clamped into the interior band.
    assert 0.05 <= _quantile_fallback([0.3, 0.31, 0.32, 0.33]) <= 0.95
    # A high cluster is clamped to the upper bound, never returned as ~1.0.
    assert _quantile_fallback([0.98, 0.99, 1.0]) == 0.95
