"""Deterministic, dependency-free trainer for the Solen endpoint agent model.

This trainer intentionally uses ONLY the Python standard library (``math`` and
``random``). The runtime evaluator (``apps/agent/solen_agent/core/model.py``)
must stay numpy-free, and CI/this environment do not have scikit-learn or
numpy installed, so retraining here is fully reproducible with zero heavy deps.

The synthetic data generator drives the label from *security* signals only.
Environmental features (proc_count, avg_cpu, avg_mem, uptime_hours) and the
OS one-hot flags are generated independently of the label, so the model learns
they carry no signal and their weights collapse toward zero. This is the core
fix for "proc_count dominates the verdict / explanation".
"""

import argparse
import json
import math
import os
import random
import time

# Full feature set, in apps/agent/solen_agent/core/features.py order.
FEATURES = [
    'proc_count',
    'suspicious_names',
    'unsigned_bins',
    'hidden_files',
    'unusual_ports',
    'kernel_anomalies',
    'suspicious_parent_pairs',
    'persistence_count',
    'external_listen_ports',
    'outbound_connections',
    'exec_from_unusual_path',
    'masquerade_count',
    'encoded_cmdline_count',
    'evt_exec_count',
    'evt_short_lived_count',
    'evt_new_outbound_count',
    'os_darwin',
    'os_windows',
    'os_linux',
    'uptime_hours',
    'avg_cpu',
    'avg_mem',
]

# Security / behavioural / event signals that genuinely correlate with
# compromise (positive weight). Each maps to the latent score with a weight.
SECURITY_WEIGHTS = {
    'suspicious_names': 1.4,
    'unsigned_bins': 0.7,
    'hidden_files': 0.25,
    'unusual_ports': 0.9,
    'kernel_anomalies': 1.6,
    'suspicious_parent_pairs': 1.5,
    'persistence_count': 1.2,
    'external_listen_ports': 1.1,
    'outbound_connections': 0.5,
    'exec_from_unusual_path': 1.3,
    'masquerade_count': 1.6,
    'encoded_cmdline_count': 1.7,
    'evt_exec_count': 0.4,
    'evt_short_lived_count': 0.9,
    'evt_new_outbound_count': 0.8,
}

# Pure-noise environmental features: generated independently of the label.
NOISE_ENV = ['proc_count', 'avg_cpu', 'avg_mem', 'uptime_hours']


def _gen_security_value(rng: random.Random, compromised: bool) -> int:
    """Small integer counts: mostly 0, occasional spikes for the bad class."""
    if compromised:
        # Compromised hosts fire some signals; many still 0 per-feature.
        if rng.random() < 0.45:
            return rng.randint(1, 5)
        return 0
    # Benign hosts: overwhelmingly 0, with rare benign false-positive blips.
    if rng.random() < 0.06:
        return 1
    return 0


def synthesize_dataset(
    n: int = 4000,
    seed: int = 42,
) -> tuple[list[list[float]], list[int]]:
    """Generate (X, y) where y is driven by the security signals only.

    Environmental + OS features are drawn independently of the label.
    """
    rng = random.Random(seed)
    X: list[list[float]] = []
    y: list[int] = []
    for _ in range(n):
        compromised = rng.random() < 0.5

        sec: dict[str, int] = {
            name: _gen_security_value(rng, compromised) for name in SECURITY_WEIGHTS
        }

        # Latent score from the security signals + small noise. The label is a
        # noisy function of this score so the decision boundary is learnable
        # but not perfectly separable.
        score = -2.0
        for name, w in SECURITY_WEIGHTS.items():
            score += w * sec[name]
        score += rng.gauss(0.0, 0.6)
        label = 1 if score > 0.0 else 0

        # Pure-noise environment, independent of label.
        proc_count = rng.randint(50, 600)
        avg_cpu = rng.random() * 100.0
        avg_mem = rng.random() * 100.0
        uptime_hours = rng.random() * 500.0

        # Neutral one-hot OS flag.
        os_onehot = [0.0, 0.0, 0.0]
        os_onehot[rng.randint(0, 2)] = 1.0

        row: list[float] = []
        for name in FEATURES:
            if name in sec:
                row.append(float(sec[name]))
            elif name == 'proc_count':
                row.append(float(proc_count))
            elif name == 'avg_cpu':
                row.append(float(avg_cpu))
            elif name == 'avg_mem':
                row.append(float(avg_mem))
            elif name == 'uptime_hours':
                row.append(float(uptime_hours))
            elif name == 'os_darwin':
                row.append(os_onehot[0])
            elif name == 'os_windows':
                row.append(os_onehot[1])
            elif name == 'os_linux':
                row.append(os_onehot[2])
            else:  # pragma: no cover - defensive
                row.append(0.0)
        X.append(row)
        y.append(label)
    return X, y


def compute_standardization(
    X: list[list[float]],
) -> tuple[list[float], list[float]]:
    n = len(X)
    m = len(X[0])
    means = [0.0] * m
    for row in X:
        for j in range(m):
            means[j] += row[j]
    means = [v / n for v in means]
    stds = [0.0] * m
    for row in X:
        for j in range(m):
            d = row[j] - means[j]
            stds[j] += d * d
    stds = [math.sqrt(v / n) for v in stds]
    # Guard zero-variance features (e.g. a constant column).
    stds = [s if s > 1e-12 else 1.0 for s in stds]
    return means, stds


def standardize(
    X: list[list[float]],
    means: list[float],
    stds: list[float],
) -> list[list[float]]:
    return [
        [(row[j] - means[j]) / stds[j] for j in range(len(row))] for row in X
    ]


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


def train_logreg(
    X: list[list[float]],
    y: list[int],
    seed: int = 42,
    epochs: int = 300,
    lr: float = 0.3,
    l2: float = 1e-3,
    batch_size: int = 128,
) -> tuple[list[float], float]:
    """Mini-batch gradient descent logistic regression (pure Python)."""
    rng = random.Random(seed)
    n = len(X)
    m = len(X[0])
    w = [0.0] * m
    b = 0.0
    idx = list(range(n))
    for _ in range(epochs):
        rng.shuffle(idx)
        for start in range(0, n, batch_size):
            batch = idx[start:start + batch_size]
            grad_w = [0.0] * m
            grad_b = 0.0
            for i in batch:
                row = X[i]
                z = b
                for j in range(m):
                    z += w[j] * row[j]
                p = _sigmoid(z)
                err = p - y[i]
                for j in range(m):
                    grad_w[j] += err * row[j]
                grad_b += err
            bsz = len(batch)
            for j in range(m):
                # L2 regularization pulls noise-feature weights toward 0.
                grad = grad_w[j] / bsz + l2 * w[j]
                w[j] -= lr * grad
            b -= lr * (grad_b / bsz)
    return w, b


def _predict_proba_std(
    row_std: list[float],
    w: list[float],
    b: float,
) -> float:
    z = b
    for j in range(len(w)):
        z += w[j] * row_std[j]
    return _sigmoid(z)


def calibrate_threshold(
    probs: list[float],
    y: list[int],
    target_precision: float = 0.9,
) -> float:
    """Pick an operating threshold meeting a precision target.

    Among all candidate thresholds whose validation precision meets
    ``target_precision``, choose the one that maximises F1 (best
    precision/recall balance). Selecting the *F1-best* qualifying threshold
    rather than the most aggressive (lowest) one that merely grazes the
    precision target makes the operating point robust to the val/test split
    and avoids overfitting the precision boundary.

    Falls back to a score-distribution quantile (not a constant 0.5) when the
    target is unreachable. Returns a value in (0, 1).

    Candidate thresholds are constrained away from the extremes: a threshold at
    (or near) 0.0 labels everything positive and one near 1.0 labels nothing,
    so a degenerate split can otherwise "win" on a quirk of the val set. We clamp
    the candidate set to an interior band and never return a boundary value.
    """
    # Interior band: refuse degenerate thresholds at the distribution edges.
    _LO, _HI = 0.05, 0.95
    candidates = sorted(
        {round(p, 4) for p in probs if _LO <= p <= _HI}
    )
    if not candidates:
        # All scores piled at the extremes (or no probs) — fall back to a
        # robust quantile of the score distribution rather than a constant.
        return _quantile_fallback(probs)
    best_prec_t: float | None = None
    best_prec = -1.0
    chosen_t: float | None = None
    chosen_f1 = -1.0
    for t in candidates:
        tp = sum(1 for p, yi in zip(probs, y, strict=True) if p >= t and yi == 1)
        fp = sum(1 for p, yi in zip(probs, y, strict=True) if p >= t and yi == 0)
        fn = sum(1 for p, yi in zip(probs, y, strict=True) if p < t and yi == 1)
        if tp + fp == 0:
            continue
        prec = tp / (tp + fp)
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        if prec > best_prec:
            best_prec = prec
            best_prec_t = t
        if prec >= target_precision:
            f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
            if f1 > chosen_f1:
                chosen_f1 = f1
                chosen_t = t
    if chosen_t is not None:
        return chosen_t
    if best_prec_t is not None:
        return best_prec_t
    return _quantile_fallback(probs)


def _quantile_fallback(probs: list[float], q: float = 0.9) -> float:
    """A robust default operating threshold from the score distribution.

    Used when no candidate threshold meets the precision target (or all scores
    are degenerate): pick the q-quantile of the observed scores, clamped to the
    interior band, instead of a hard-coded 0.5 that ignores how the model
    actually scores this data. Empty input → 0.5 (nothing better to say)."""
    if not probs:
        return 0.5
    ordered = sorted(probs)
    idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
    t = ordered[idx]
    return float(min(0.95, max(0.05, t)))


def evaluate(
    probs: list[float],
    y: list[int],
    threshold: float,
) -> dict[str, float]:
    tp = sum(1 for p, yi in zip(probs, y, strict=True) if p >= threshold and yi == 1)
    fp = sum(1 for p, yi in zip(probs, y, strict=True) if p >= threshold and yi == 0)
    tn = sum(1 for p, yi in zip(probs, y, strict=True) if p < threshold and yi == 0)
    fn = sum(1 for p, yi in zip(probs, y, strict=True) if p < threshold and yi == 1)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / len(y) if y else 0.0
    return {
        'precision': precision,
        'recall': recall,
        'fpr': fpr,
        'accuracy': accuracy,
    }


def train_and_export(
    out_model_path: str,
    out_metrics_path: str | None = None,
    n: int = 4000,
    seed: int = 42,
    target_precision: float = 0.9,
) -> dict[str, object]:
    random.seed(seed)

    X, y = synthesize_dataset(n=n, seed=seed)

    # Deterministic 70/15/15 train/val/test split.
    rng = random.Random(seed + 1)
    order = list(range(len(X)))
    rng.shuffle(order)
    n_train = int(0.7 * len(order))
    n_val = int(0.15 * len(order))
    train_idx = order[:n_train]
    val_idx = order[n_train:n_train + n_val]
    test_idx = order[n_train + n_val:]

    X_train = [X[i] for i in train_idx]
    y_train = [y[i] for i in train_idx]

    # Standardization is computed on the training split only.
    means, stds = compute_standardization(X_train)
    X_train_std = standardize(X_train, means, stds)

    w, b = train_logreg(X_train_std, y_train, seed=seed)

    # Calibrate threshold on the validation split.
    X_val_std = standardize([X[i] for i in val_idx], means, stds)
    y_val = [y[i] for i in val_idx]
    val_probs = [_predict_proba_std(row, w, b) for row in X_val_std]
    threshold = calibrate_threshold(val_probs, y_val, target_precision)

    # Final metrics on the held-out test split.
    X_test_std = standardize([X[i] for i in test_idx], means, stds)
    y_test = [y[i] for i in test_idx]
    test_probs = [_predict_proba_std(row, w, b) for row in X_test_std]
    metrics_core = evaluate(test_probs, y_test, threshold)

    model = {
        'feature_names': FEATURES,
        'weights': w,
        'bias': b,
        'feature_means': means,
        'feature_stds': stds,
        'threshold': threshold,
    }
    os.makedirs(os.path.dirname(out_model_path), exist_ok=True)
    with open(out_model_path, 'w') as f:
        json.dump(model, f, indent=2)
    print('wrote model to', out_model_path)

    metrics = {
        'precision': metrics_core['precision'],
        'recall': metrics_core['recall'],
        'fpr': metrics_core['fpr'],
        'accuracy': metrics_core['accuracy'],
        'threshold': threshold,
        'n_samples': n,
        'seed': seed,
        'features': FEATURES,
        'generated_at': int(time.time()),
    }
    if out_metrics_path:
        os.makedirs(os.path.dirname(out_metrics_path), exist_ok=True)
        with open(out_metrics_path, 'w') as f:
            json.dump(metrics, f, indent=2)
        print('wrote metrics to', out_metrics_path)

    return metrics


if __name__ == '__main__':
    here = os.path.dirname(os.path.abspath(__file__))
    models_dir = os.path.abspath(os.path.join(here, '..', 'apps', 'agent', 'models'))
    os.makedirs(models_dir, exist_ok=True)

    parser = argparse.ArgumentParser(description='Train logistic model and export artifacts')
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--n', type=int, default=4000)
    parser.add_argument('--target-precision', type=float, default=0.9)
    parser.add_argument('--out-model', default=os.path.join(models_dir, 'weights.json'))
    parser.add_argument('--out-metrics', default=os.path.join(models_dir, 'metrics.json'))
    args = parser.parse_args()

    m = train_and_export(
        out_model_path=args.out_model,
        out_metrics_path=args.out_metrics,
        n=args.n,
        seed=args.seed,
        target_precision=args.target_precision,
    )
    print('metrics:', json.dumps({k: m[k] for k in ('precision', 'recall', 'fpr', 'accuracy', 'threshold')}, indent=2))
