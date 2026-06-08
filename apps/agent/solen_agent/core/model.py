from __future__ import annotations

import json
import math
from typing import Any


def sigmoid(x: float) -> float:
    # Branchless-overflow-safe logistic. The naive ``1/(1+exp(-x))`` raises
    # OverflowError for large negative x (~ x < -700) because ``exp(-x)``
    # overflows; this is the live inference hot path, so use the numerically
    # stable two-branch form (matching the trainer's ``_sigmoid``).
    if x >= 0:
        return 1.0 / (1.0 + math.exp(-x))
    ez = math.exp(x)
    return ez / (1.0 + ez)


class LightweightLogisticModel:
    def __init__(
        self,
        feature_names: list[str],
        weights: list[float],
        bias: float,
        threshold: float,
        feature_means: list[float] | None = None,
        feature_stds: list[float] | None = None,
    ) -> None:
        self.feature_names = feature_names
        self.weights = weights
        self.bias = bias
        self.threshold = threshold
        # Optional per-feature standardization, aligned to feature_names.
        # When absent (None / empty), the model behaves exactly like the
        # legacy raw-feature logistic regression for backward compatibility.
        self.feature_means = feature_means or None
        self.feature_stds = feature_stds or None
        # predict_proba indexes weights / means / stds positionally against
        # the feature vector, so any length disagreement silently mis-binds
        # or drops features. Reject such a model at construction time rather
        # than ship wrong verdicts.
        if len(self.weights) != len(self.feature_names):
            raise ValueError(
                f'weights/feature_names length mismatch: '
                f'{len(self.weights)} != {len(self.feature_names)}'
            )
        if self.feature_means is not None or self.feature_stds is not None:
            means_len = len(self.feature_means) if self.feature_means else 0
            stds_len = len(self.feature_stds) if self.feature_stds else 0
            if means_len != len(self.weights) or stds_len != len(self.weights):
                raise ValueError(
                    f'standardization arrays must align with weights: '
                    f'len(weights)={len(self.weights)}, '
                    f'len(feature_means)={means_len}, '
                    f'len(feature_stds)={stds_len}'
                )

    @property
    def standardized(self) -> bool:
        return bool(self.feature_means) and bool(self.feature_stds)

    @staticmethod
    def from_dict(d: dict[str, Any]) -> LightweightLogisticModel:
        means = d.get('feature_means') or None
        stds = d.get('feature_stds') or None
        return LightweightLogisticModel(
            d.get('feature_names', []),
            d.get('weights', []),
            d.get('bias', 0.0),
            d.get('threshold', 0.5),
            means,
            stds,
        )

    @staticmethod
    def load_json(path: str) -> LightweightLogisticModel:
        with open(path) as f:
            data = json.load(f)
        return LightweightLogisticModel.from_dict(data)

    def _std(self, i: int) -> float:
        # Guard against zero / missing std: a zero-variance feature
        # contributes nothing meaningful, so divide by 1.0.
        if not self.feature_stds or i >= len(self.feature_stds):
            return 1.0
        s = self.feature_stds[i]
        return s if s != 0.0 else 1.0

    def _mean(self, i: int) -> float:
        if not self.feature_means or i >= len(self.feature_means):
            return 0.0
        return self.feature_means[i]

    def vectorize(self, features_dict: dict[str, float]) -> list[float]:
        """Build the model's feature vector from a feature dict.

        Crucially this distinguishes *absent* features from features whose
        value is genuinely 0. For a standardized model, filling an absent
        feature with raw 0.0 makes its standardized contribution
        ``(0 - mean) / std`` — a strong spurious signal, not the intended
        "missing/neutral". Instead we substitute the model's
        ``feature_means[i]`` for any feature the extractor didn't produce, so
        the standardized value is exactly 0 (neutral) and the feature
        contributes nothing. A non-standardized model has no mean to borrow, so
        absent features fall back to 0.0 (its long-standing behaviour).
        """
        vec: list[float] = []
        standardized = self.standardized
        for i, name in enumerate(self.feature_names):
            if name in features_dict:
                vec.append(float(features_dict[name]))
            elif standardized:
                # Neutral fill: the mean standardizes to 0, contributing 0.
                vec.append(self._mean(i))
            else:
                vec.append(0.0)
        return vec

    def predict_proba(self, feature_vector: list[float]) -> float:
        # Assumes feature_vector aligns to self.feature_names order
        s = self.bias
        if self.standardized:
            for i in range(min(len(self.weights), len(feature_vector))):
                x = (float(feature_vector[i]) - self._mean(i)) / self._std(i)
                s += self.weights[i] * x
        else:
            for i in range(min(len(self.weights), len(feature_vector))):
                s += self.weights[i] * float(feature_vector[i])
        return sigmoid(s)

    def predict_label(self, feature_vector: list[float]) -> int:
        p = self.predict_proba(feature_vector)
        return 1 if p >= self.threshold else 0

    def explain_top(
        self,
        features_dict: dict[str, float],
        top_k: int = 3,
    ) -> list[tuple[float, str, float, float]]:
        scored: list[tuple[float, str, float, float]] = []
        standardized = self.standardized
        for i, name in enumerate(self.feature_names):
            if i >= len(self.weights):
                break
            # Mirror vectorize()'s missing-feature semantics: an absent feature
            # of a standardized model fills with the mean (→ standardized 0, no
            # contribution) so it can't surface as a spurious top "driver". A
            # non-standardized model has no mean to borrow → 0.0.
            if name in features_dict:
                val = float(features_dict[name])
            elif standardized:
                val = self._mean(i)
            else:
                val = 0.0
            if self.standardized:
                # Rank by standardized contribution so a raw feature's
                # magnitude (e.g. proc_count ~ hundreds) cannot dominate.
                # The reported value remains the raw value.
                contrib = self.weights[i] * (val - self._mean(i)) / self._std(i)
            else:
                contrib = self.weights[i] * val
            scored.append((abs(contrib), name, val, self.weights[i]))
        scored.sort(key=lambda t: t[0], reverse=True)
        return scored[:top_k]
