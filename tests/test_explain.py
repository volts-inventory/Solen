import unittest

from apps.agent.solen_agent.core import LightweightLogisticModel


class TestExplain(unittest.TestCase):
    def test_explain_top_returns_sorted(self):
        model = LightweightLogisticModel(
            feature_names=['a', 'b', 'c'],
            weights=[1.0, -2.0, 0.5],
            bias=0.0,
            threshold=0.5,
        )
        features = {'a': 1.0, 'b': 3.0, 'c': 10.0}
        top = model.explain_top(features, top_k=2)
        # Each item is (abs(weight*val), name, val, weight)
        self.assertEqual(len(top), 2)
        self.assertGreaterEqual(top[0][0], top[1][0])

    def test_explain_top_ranks_by_standardized_contribution(self):
        # With standardization present, a large raw magnitude must NOT
        # dominate the ranking: ranking uses abs(w*(val-mean)/std), while the
        # reported value stays raw. This is the core "proc_count dominates" fix.
        model = LightweightLogisticModel(
            feature_names=['raw_big', 'signal'],
            weights=[0.02, 1.0],
            bias=0.0,
            threshold=0.5,
            feature_means=[300.0, 0.0],
            feature_stds=[150.0, 1.0],
        )
        top = model.explain_top({'raw_big': 600.0, 'signal': 1.0}, top_k=2)
        self.assertEqual(top[0][1], 'signal')
        reported = {name: val for _, name, val, _ in top}
        self.assertEqual(reported['raw_big'], 600.0)


if __name__ == '__main__':
    unittest.main()


