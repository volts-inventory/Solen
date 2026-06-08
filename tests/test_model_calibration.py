"""Regression tests pinning the "model fix" workstream (§3).

These tests lock shut the reported bug: the bundled model used to be a
12-feature raw logistic regression where the unbounded ``proc_count`` count
dominated both the verdict and its ``explain_top`` driver list, so verdicts
tracked how *busy* a host was rather than whether it was compromised.

The tests assert *properties* of the freshly trained, standardized,
full-feature model (which features do / do not drive a verdict), not exact
weight values, so they remain robust to the trainer seed.
"""

import math
import os
import unittest

from apps.agent.solen_agent.core import extract_features
from apps.agent.solen_agent.core.model import LightweightLogisticModel

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, '..'))
WEIGHTS_PATH = os.path.join(REPO_ROOT, 'apps', 'agent', 'models', 'weights.json')

ENV_FEATURES = {'proc_count', 'avg_cpu', 'avg_mem', 'uptime_hours'}
OS_FEATURES = {'os_darwin', 'os_windows', 'os_linux'}
ENV_AND_OS = ENV_FEATURES | OS_FEATURES


def _vec(model: LightweightLogisticModel, feats: dict[str, float]) -> list[float]:
    return [float(feats.get(n, 0.0)) for n in model.feature_names]


class FullDummyCollector:
    """Collector implementing every capability extract_features probes."""

    def list_processes(self):
        return []

    def count_suspicious_process_names(self):
        return 0

    def count_unsigned_binaries(self):
        return 0

    def count_hidden_files(self):
        return 0

    def count_unusual_listen_ports(self):
        return 0

    def kernel_anomaly_score(self):
        return 0.0

    def count_suspicious_parent_child_pairs(self):
        return 0

    def count_persistence_entries(self):
        return 0

    def count_external_listen_ports(self):
        return 0

    def count_outbound_connections(self):
        return 0

    def count_exec_from_unusual_path(self):
        return 0

    def count_masquerade_procs(self):
        return 0

    def count_encoded_cmdlines(self):
        return 0

    def uptime_hours(self):
        return 1.0


class TestBundledModelProperties(unittest.TestCase):
    """Properties of the real, committed weights.json."""

    @classmethod
    def setUpClass(cls):
        cls.model = LightweightLogisticModel.load_json(WEIGHTS_PATH)

    def test_bundled_model_is_standardized_full_feature(self):
        m = self.model
        self.assertEqual(len(m.feature_names), 22)
        self.assertTrue(m.standardized)
        self.assertEqual(len(m.weights), len(m.feature_names))
        self.assertEqual(len(m.feature_means), len(m.feature_names))
        self.assertEqual(len(m.feature_stds), len(m.feature_names))

    def test_model_features_match_extract_features(self):
        # The model and the feature extractor must never drift apart.
        extracted = extract_features(FullDummyCollector())
        self.assertEqual(
            set(self.model.feature_names),
            set(extracted.keys()),
            'weights.json feature_names must match extract_features keys exactly',
        )

    def test_environmental_features_have_negligible_weight(self):
        # proc_count / cpu / mem / uptime were the bug; their learned weights
        # must collapse toward zero relative to the security signals.
        m = self.model
        weights = dict(zip(m.feature_names, m.weights, strict=True))
        max_env = max(abs(weights[n]) for n in ENV_AND_OS)
        security = [
            'suspicious_names', 'kernel_anomalies', 'masquerade_count',
            'encoded_cmdline_count', 'exec_from_unusual_path',
        ]
        min_sec = min(abs(weights[n]) for n in security)
        self.assertLess(max_env, 0.3)
        self.assertGreater(min_sec, max_env * 3)

    def test_busy_but_benign_host_scores_clean(self):
        # The reported bug, pinned: a very busy but otherwise clean host.
        m = self.model
        feats = {n: 0.0 for n in m.feature_names}
        feats.update({
            'proc_count': 600.0,
            'avg_cpu': 90.0,
            'avg_mem': 85.0,
            'uptime_hours': 480.0,
            'os_linux': 1.0,
        })
        self.assertEqual(m.predict_label(_vec(m, feats)), 0)
        top = m.explain_top(feats, top_k=3)
        top_names = {name for _, name, _, _ in top}
        self.assertFalse(
            top_names & ENV_FEATURES,
            f'no environmental feature should drive a benign verdict: {top_names}',
        )

    def test_compromised_host_scores_malicious_with_security_drivers(self):
        m = self.model
        feats = {n: 0.0 for n in m.feature_names}
        feats.update({
            'suspicious_names': 2.0,
            'hidden_files': 4.0,
            'exec_from_unusual_path': 3.0,
            'encoded_cmdline_count': 1.0,
            'evt_short_lived_count': 2.0,
            # Normal, even quiet, environment.
            'proc_count': 120.0,
            'avg_cpu': 15.0,
            'avg_mem': 30.0,
            'uptime_hours': 50.0,
            'os_linux': 1.0,
        })
        self.assertEqual(m.predict_label(_vec(m, feats)), 1)
        top = m.explain_top(feats, top_k=3)
        top_names = {name for _, name, _, _ in top}
        self.assertFalse(
            top_names & ENV_AND_OS,
            f'top drivers must be security/behavioural/event features: {top_names}',
        )


class TestStandardizationRuntime(unittest.TestCase):
    """Standardization round-trip + legacy backward compatibility."""

    def test_standardized_predict_proba_matches_hand_computation(self):
        model = LightweightLogisticModel(
            feature_names=['a', 'b'],
            weights=[0.5, -1.5],
            bias=0.2,
            threshold=0.5,
            feature_means=[10.0, 100.0],
            feature_stds=[2.0, 50.0],
        )
        x = [14.0, 200.0]
        s = 0.2
        s += 0.5 * (14.0 - 10.0) / 2.0
        s += -1.5 * (200.0 - 100.0) / 50.0
        expected = 1.0 / (1.0 + math.exp(-s))
        self.assertAlmostEqual(model.predict_proba(x), expected, places=12)

    def test_zero_std_is_guarded(self):
        # A zero-variance feature must divide by 1.0, not blow up.
        model = LightweightLogisticModel(
            feature_names=['a', 'b'],
            weights=[1.0, 1.0],
            bias=0.0,
            threshold=0.5,
            feature_means=[0.0, 5.0],
            feature_stds=[0.0, 1.0],
        )
        # Should not raise; std[0]==0 -> treated as 1.0.
        p = model.predict_proba([3.0, 6.0])
        s = 1.0 * (3.0 - 0.0) / 1.0 + 1.0 * (6.0 - 5.0) / 1.0
        self.assertAlmostEqual(p, 1.0 / (1.0 + math.exp(-s)), places=12)

    def test_legacy_model_without_standardization_unchanged(self):
        # A model JSON WITHOUT means/stds must behave exactly as the legacy
        # raw-feature logistic regression.
        legacy = LightweightLogisticModel(
            feature_names=['a', 'b'],
            weights=[0.5, -1.5],
            bias=0.2,
            threshold=0.5,
        )
        self.assertFalse(legacy.standardized)
        x = [4.0, 3.0]
        s = 0.2 + 0.5 * 4.0 + -1.5 * 3.0
        self.assertAlmostEqual(legacy.predict_proba(x), 1.0 / (1.0 + math.exp(-s)), places=12)

    def test_explain_top_uses_raw_contribution_in_legacy_path(self):
        # Without standardization, ranking is by abs(weight * raw value).
        legacy = LightweightLogisticModel(
            feature_names=['a', 'b', 'c'],
            weights=[1.0, -2.0, 0.5],
            bias=0.0,
            threshold=0.5,
        )
        top = legacy.explain_top({'a': 1.0, 'b': 3.0, 'c': 10.0}, top_k=1)
        # |w*val|: a=1, b=6, c=5 -> 'b' is the largest raw contribution.
        self.assertEqual(top[0][1], 'b')

    def test_explain_top_reports_raw_value_with_standardized_ranking(self):
        # Ranking uses standardized contribution; reported value stays raw.
        model = LightweightLogisticModel(
            feature_names=['big', 'small'],
            weights=[0.01, 1.0],
            bias=0.0,
            threshold=0.5,
            feature_means=[300.0, 0.0],
            feature_stds=[150.0, 1.0],
        )
        # 'big' has a large raw value but tiny standardized contribution;
        # 'small' should rank first.
        top = model.explain_top({'big': 600.0, 'small': 2.0}, top_k=2)
        self.assertEqual(top[0][1], 'small')
        big = next(t for t in top if t[1] == 'big')
        self.assertEqual(big[2], 600.0)  # raw value preserved in report


class TestSigmoidOverflowSafe(unittest.TestCase):
    """Finding 1: predict_proba must not raise on extreme inputs."""

    def test_predict_proba_extreme_negative_does_not_overflow(self):
        # A large negative logit used to raise OverflowError via 1/(1+exp(-x))
        # when exp(-x) overflowed (~ x < -700). It must now return ~0.0.
        model = LightweightLogisticModel(
            feature_names=['a'],
            weights=[1000.0],
            bias=0.0,
            threshold=0.5,
        )
        p = model.predict_proba([-1000.0])  # logit = -1e6
        self.assertGreaterEqual(p, 0.0)
        self.assertLessEqual(p, 1.0)
        self.assertAlmostEqual(p, 0.0, places=6)

    def test_predict_proba_extreme_positive_in_range(self):
        model = LightweightLogisticModel(
            feature_names=['a'],
            weights=[1000.0],
            bias=0.0,
            threshold=0.5,
        )
        p = model.predict_proba([1000.0])  # logit = +1e6
        self.assertGreaterEqual(p, 0.0)
        self.assertLessEqual(p, 1.0)
        self.assertAlmostEqual(p, 1.0, places=6)


class TestModelLengthValidation(unittest.TestCase):
    """Finding 2: construction / load must reject misaligned arrays."""

    def test_weights_feature_names_mismatch_raises(self):
        with self.assertRaises(ValueError):
            LightweightLogisticModel(
                feature_names=['a', 'b'],
                weights=[1.0],  # too short
                bias=0.0,
                threshold=0.5,
            )

    def test_standardization_length_mismatch_raises(self):
        with self.assertRaises(ValueError):
            LightweightLogisticModel(
                feature_names=['a', 'b'],
                weights=[1.0, 2.0],
                bias=0.0,
                threshold=0.5,
                feature_means=[0.0, 0.0],
                feature_stds=[1.0],  # too short
            )

    def test_from_dict_mismatch_raises(self):
        with self.assertRaises(ValueError):
            LightweightLogisticModel.from_dict({
                'feature_names': ['a', 'b', 'c'],
                'weights': [1.0, 2.0],  # 2 != 3
                'bias': 0.0,
                'threshold': 0.5,
            })

    def test_from_dict_aligned_ok(self):
        m = LightweightLogisticModel.from_dict({
            'feature_names': ['a', 'b'],
            'weights': [1.0, 2.0],
            'bias': 0.0,
            'threshold': 0.5,
            'feature_means': [0.0, 0.0],
            'feature_stds': [1.0, 1.0],
        })
        self.assertTrue(m.standardized)


if __name__ == '__main__':
    unittest.main()
