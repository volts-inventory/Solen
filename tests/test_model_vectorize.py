"""Finding 13: absent features must be filled with the model's mean (which
standardizes to 0 / neutral), NOT raw 0.0 which for a standardized model is a
strong spurious signal."""

from __future__ import annotations

from apps.agent.solen_agent.core.features import vectorize_features
from apps.agent.solen_agent.core.model import LightweightLogisticModel


def _std_model():
    # Two features; both standardized with mean=10, std=2. A weight of 1.0 each.
    return LightweightLogisticModel(
        feature_names=['a', 'b'],
        weights=[1.0, 1.0],
        bias=0.0,
        threshold=0.5,
        feature_means=[10.0, 10.0],
        feature_stds=[2.0, 2.0],
    )


def test_absent_feature_fills_with_mean_for_standardized_model():
    m = _std_model()
    # 'b' is absent → should be filled with mean (10.0), not 0.0.
    vec = m.vectorize({'a': 10.0})
    assert vec == [10.0, 10.0]
    # The absent feature contributes 0 to the score (standardized mean = 0).
    present_only = m.predict_proba([10.0, 10.0])
    assert m.predict_proba(vec) == present_only


def test_absent_vs_zero_are_distinguished():
    m = _std_model()
    absent = m.vectorize({'a': 10.0})          # b absent → mean
    explicit_zero = m.vectorize({'a': 10.0, 'b': 0.0})  # b == 0 → raw 0
    assert absent[1] == 10.0
    assert explicit_zero[1] == 0.0
    # The standardized contribution of a genuine 0 is strongly negative, so the
    # two must NOT score the same (the whole point of Finding 13).
    assert m.predict_proba(absent) != m.predict_proba(explicit_zero)


def test_non_standardized_model_absent_fills_zero():
    m = LightweightLogisticModel(
        feature_names=['a', 'b'], weights=[1.0, 1.0], bias=0.0, threshold=0.5,
    )
    assert m.vectorize({'a': 3.0}) == [3.0, 0.0]


def test_explain_top_absent_feature_is_neutral_for_standardized_model():
    # Round 2 finding 6: explain_top used .get(name, 0.0) for absent features,
    # diverging from vectorize()'s mean substitution. For a standardized model
    # that made a never-emitted feature surface as a spurious top "driver"
    # (its standardized contribution would be (0 - mean)/std). Mirroring the
    # mean fallback makes its contribution exactly 0 (neutral), matching the
    # inference semantics.
    m = _std_model()
    # 'b' absent; 'a' present at its mean (also a 0 contribution). With the old
    # behaviour 'b' would dominate with a large negative standardized value.
    top = m.explain_top({'a': 10.0}, top_k=2)
    by_name = {name: contrib for contrib, name, _val, _w in top}
    assert by_name['b'] == 0.0
    # The reported value for the absent feature is the borrowed mean.
    val_b = next(val for _c, name, val, _w in top if name == 'b')
    assert val_b == 10.0


def test_explain_top_non_standardized_absent_fills_zero():
    m = LightweightLogisticModel(
        feature_names=['a', 'b'], weights=[1.0, 1.0], bias=0.0, threshold=0.5,
    )
    top = m.explain_top({'a': 3.0}, top_k=2)
    val_b = next(val for _c, name, val, _w in top if name == 'b')
    assert val_b == 0.0


# --- vectorize_features (the loop.py fallback for model doubles) ----------

def test_vectorize_features_absent_fills_zero_without_means():
    # Backward-compatible default: no means → absent features fall back to 0.0.
    assert vectorize_features(['a', 'b'], {'a': 3.0}) == [3.0, 0.0]


def test_vectorize_features_absent_fills_mean_when_means_given():
    # When the caller supplies feature_means (a standardized model double),
    # absent features must mirror model.vectorize and fill with the mean, not the
    # spurious raw 0.0 footgun.
    vec = vectorize_features(['a', 'b'], {'a': 5.0}, feature_means=[10.0, 20.0])
    assert vec == [5.0, 20.0]


def test_vectorize_features_present_zero_is_not_mean_filled():
    # A feature that is genuinely 0 is kept as 0, distinct from absent.
    vec = vectorize_features(['a', 'b'], {'a': 5.0, 'b': 0.0}, feature_means=[1.0, 2.0])
    assert vec == [5.0, 0.0]


def test_vectorize_features_matches_model_vectorize_for_standardized_double():
    m = _std_model()
    feats = {'a': 7.0}  # 'b' absent
    assert (
        vectorize_features(m.feature_names, feats, m.feature_means)
        == m.vectorize(feats)
    )
