"""Semi-supervised retraining of the agent detector model from telemetry.

The agent's verdict model is a pure-Python logistic regression. This service
rebuilds it from *production* data without any heavy ML deps (no numpy/sklearn
— CI doesn't have them and the runtime evaluator must stay numpy-free):

1. **Features (X)** come from `inference` alerts — each carries the 22-feature
   vector the agent scored, in `payload['features']`.
2. **Labels (y)** are derived by *corroboration* with the other detectors,
   never hand-labeled:
     * positive — an inference tick on an agent that fired an IOA / IOC /
       memory-anomaly hit within `cooccurrence_seconds` of it (something bad
       was genuinely happening on that host at that moment);
     * negative — an inference tick on an agent that fired **no**
       corroborating detector hit *of any kind* in the whole window (a
       demonstrably clean host). Whether a hit carries an agent clock ``ts`` is
       irrelevant here: a host that fired ANY corroborating hit is never
       treated as clean, so it cannot contribute negatives;
     * the ambiguous middle stays **unlabeled** — this covers both a quiet
       tick on a host that's noisy elsewhere AND every tick on a host that
       fired corroborating hits which all lack a usable ``ts`` (we know that
       host is not clean, but without a shared clock we can't pin which ticks
       co-occurred, so we refuse to label them either way rather than mislabel
       a compromised host's vectors as benign).
3. **Semi-supervised self-training** then folds the unlabeled pool in via
   high-confidence pseudo-labels, so the large unlabeled set sharpens the
   boundary the sparse corroborated labels define. The labeled set is split
   THREE ways (stratified train/val/test): the model is fit on train, its
   threshold calibrated on val, and metrics reported on an untouched test
   split. Each self-training round is *selected* against the held-out
   VALIDATION split — pseudo-labels are capped per class and down-weighted,
   and a round that regresses validation accuracy is rolled back — so
   confirmation-bias runaway can't silently ship. Only the frozen selected
   round is then scored on the untouched test split for the reported metrics.

The result is a *candidate* artifact — it never reaches agents until an
operator promotes it (see the model registry / API).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import random
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from ..db.models import Alert

# Canonical feature order — must match the agent's feature extractor and the
# shipped weights.json. A test asserts these stay in lockstep.
FEATURE_NAMES = [
    'proc_count', 'suspicious_names', 'unsigned_bins', 'hidden_files',
    'unusual_ports', 'kernel_anomalies', 'suspicious_parent_pairs',
    'persistence_count', 'external_listen_ports', 'outbound_connections',
    'exec_from_unusual_path', 'masquerade_count', 'encoded_cmdline_count',
    'evt_exec_count', 'evt_short_lived_count', 'evt_new_outbound_count',
    'os_darwin', 'os_windows', 'os_linux', 'uptime_hours', 'avg_cpu', 'avg_mem',
]

# Alert kinds whose presence corroborates that a host was compromised.
CORROBORATING_KINDS = ('ioa', 'ioc', 'memory_anomaly')

# NOTE (label-leakage, finding 19a): several FEATURE_NAMES entries
# (`suspicious_parent_pairs`, `masquerade_count`, `encoded_cmdline_count`,
# `exec_from_unusual_path`, `persistence_count`) summarize the SAME on-host
# behaviour the IOA/IOC corroboration uses to *derive* the label. Feeding them
# as model inputs is therefore partial label leakage — the model can shortcut
# to "did a corroborating detector fire?" instead of learning an independent
# signal, inflating apparent precision/recall.
#
# We deliberately do NOT drop these columns here: `FEATURE_NAMES` is contracted
# to stay byte-for-byte in lockstep with the agent's feature extractor and the
# shipped `weights.json` (asserted by a test), so the served model vector must
# keep every slot. The correct long-term fix is to either (a) exclude these
# from training *and* retire them from the agent extractor in the same release,
# or (b) move to an independent (non-corroboration) label source. Until then
# the inflated metrics are partly mitigated by the promotion quality gate
# (`app/api/models.py`), which requires reliable held-out metrics before a
# candidate can reach agents. Documented residual rather than a silent leak.
LEAKY_FEATURES = (
    'suspicious_parent_pairs',
    'masquerade_count',
    'encoded_cmdline_count',
    'exec_from_unusual_path',
    'persistence_count',
)

# Minimum labels required to train a trustworthy model. Below this we refuse
# rather than ship a model fit to a handful of points.
MIN_POSITIVE = 8
MIN_NEGATIVE = 8


class InsufficientLabelsError(Exception):
    """Raised when corroboration yields too few labels to train safely."""

    def __init__(self, n_positive: int, n_negative: int) -> None:
        self.n_positive = n_positive
        self.n_negative = n_negative
        super().__init__(
            f'insufficient corroborated labels: {n_positive} positive '
            f'(need {MIN_POSITIVE}), {n_negative} negative (need {MIN_NEGATIVE})'
        )


@dataclass
class Dataset:
    labeled_X: list[list[float]] = field(default_factory=list)
    labeled_y: list[int] = field(default_factory=list)
    unlabeled_X: list[list[float]] = field(default_factory=list)

    @property
    def n_positive(self) -> int:
        return sum(1 for v in self.labeled_y if v == 1)

    @property
    def n_negative(self) -> int:
        return sum(1 for v in self.labeled_y if v == 0)


def _vectorize(features: dict) -> list[float]:
    out: list[float] = []
    for name in FEATURE_NAMES:
        try:
            out.append(float(features.get(name, 0.0)))
        except (TypeError, ValueError):
            out.append(0.0)
    return out


# Max confident-benign samples a single clean host may contribute. One
# quiet host emits thousands of inference ticks; without a cap it would
# flood the benign class and teach the model that "everything the rule
# engines miss is benign" (selection bias + class dominance). We sample a
# small deterministic subset per agent instead. The clean-host label policy
# itself is unchanged — this only bounds its bias.
MAX_BENIGN_PER_AGENT = 4

# Max corroborated-positive samples a single compromised host may contribute.
# Symmetric in spirit to the benign cap (finding 19b): one host in a tight
# attack loop emits many co-occurring inference ticks; without a cap it would
# dominate the positive class and teach a host-specific boundary. The cap is
# more generous than the benign one because positives are the scarcer, more
# valuable class — we only want to clip a pathological single-host flood, not
# legitimately diverse positives. A non-positive value disables the cap.
MAX_POSITIVE_PER_AGENT = 64


def build_dataset(
    db: Session,
    org_id: int,
    *,
    window_hours: int = 30 * 24,
    cooccurrence_seconds: int = 300,
    now: dt.datetime | None = None,
    max_benign_per_agent: int = MAX_BENIGN_PER_AGENT,
    max_positive_per_agent: int = MAX_POSITIVE_PER_AGENT,
    seed: int = 42,
) -> Dataset:
    """Assemble the corroboration-labeled dataset for an org (see module doc).

    Co-occurrence uses a SINGLE clock — the agent-reported ``ts`` — for both
    the inference tick and the detector hits, so we never compare an agent
    clock against the server's ``received_at`` (clock skew would corrupt the
    windowed match). Rows lacking ``ts`` cannot be placed on that clock, but
    they still tell us a host is *not clean*: a corroborating hit with no
    ``ts`` can't anchor a co-occurrence window, yet its mere presence marks
    the host as having fired a real detector hit, so that host's inference
    ticks are routed to the unlabeled pool (never the benign pool — labeling a
    compromised host's vectors benign is the dangerous inverse of ground
    truth). Inference ticks lacking ``ts`` likewise stay unlabeled. The
    ``received_at >= cutoff`` window filter still bounds
    *which inference ticks* we consider; corroborating hits are loaded with a
    slightly widened lower bound (``cutoff - cooccurrence_seconds``) so a hit
    received just before the boundary can still corroborate a boundary tick
    (it only bounds *which* rows we load, not how they're matched).

    Confident-benign samples are capped per agent (``max_benign_per_agent``):
    one clean host emits far more inference ticks than a compromised one, so
    an uncapped clean host would dominate the benign class. We keep a small
    deterministic per-agent subset instead.
    """
    now = now or dt.datetime.now(dt.UTC).replace(tzinfo=None)
    cutoff = now - dt.timedelta(hours=window_hours)
    # Corroborating hits are loaded with a slightly widened lower bound so a
    # hit received just before the cutoff tick can still match a boundary
    # inference tick within ``cooccurrence_seconds``; inference ticks keep the
    # exact ``cutoff`` window (applied in the loop below).
    hit_cutoff = cutoff - dt.timedelta(seconds=cooccurrence_seconds)

    # Deterministic ordering: Postgres returns rows in arbitrary order absent an
    # explicit ORDER BY, and that order drives both the per-agent benign
    # ``rng.sample`` selection and the labeled vector append order (then
    # index-shuffled in ``_train_logreg``). Sort so two retrains on the same
    # data + seed produce byte-identical weights/threshold/sha256.
    rows = (
        db.query(Alert.agent_id, Alert.kind, Alert.ts, Alert.received_at, Alert.payload)
        .filter(Alert.org_id == org_id, Alert.received_at >= hit_cutoff)
        .order_by(Alert.agent_id, Alert.ts, Alert.id)
        .all()
    )

    # Per-agent sorted agent-clock timestamps of corroborating detector hits.
    # Hits without an agent `ts` are dropped *from the co-occurrence clock*
    # (they can't anchor a window) but still recorded in `fired_corroborating`
    # below, so the host is never mistaken for clean.
    hits_by_agent: dict[str, list[float]] = {}
    # Every agent that fired ANY corroborating hit in the window, regardless of
    # whether that hit carried a usable `ts`. The labeling contract's negative
    # is "an agent that fired NO corroborating hit at all", so this — not the
    # ts-bearing `hits_by_agent` — is the test for clean-host eligibility.
    fired_corroborating: set[str] = set()
    # Inference ticks carry their agent `ts` (or None when absent).
    inferences: list[tuple[str, float | None, dict]] = []
    for agent_id, kind, ts, received_at, payload in rows:
        when = float(ts) if ts is not None else None
        if kind in CORROBORATING_KINDS:
            fired_corroborating.add(agent_id)
            if when is not None:
                hits_by_agent.setdefault(agent_id, []).append(when)
        elif kind == 'inference':
            # Inference ticks keep the exact cutoff window; the widened load
            # above only pulls extra corroborating hits, never extra ticks.
            if received_at is not None and received_at < cutoff:
                continue
            feats = (payload or {}).get('features')
            if isinstance(feats, dict):
                inferences.append((agent_id, when, feats))
    for ts_list in hits_by_agent.values():
        ts_list.sort()

    # Collect candidate benign AND positive vectors per agent so we can cap
    # BOTH classes per host — otherwise one compromised host's many co-occurring
    # ticks would dominate the positive class exactly as one quiet host would
    # dominate benign (host-driven class imbalance). Unlabeled flows through.
    benign_by_agent: dict[str, list[list[float]]] = {}
    positive_by_agent: dict[str, list[list[float]]] = {}
    ds = Dataset()
    for agent_id, when, feats in inferences:
        vec = _vectorize(feats)
        if agent_id not in fired_corroborating:
            # Clean host across the whole window (fired NO corroborating hit of
            # any kind) -> candidate confident benign, subject to the per-agent
            # cap below.
            benign_by_agent.setdefault(agent_id, []).append(vec)
            continue
        # The host fired at least one corroborating hit, so it is NOT clean and
        # can never contribute negatives — even if every such hit lacked a
        # usable `ts`. Its ticks are positive only on a confirmed co-occurrence
        # match; otherwise they stay unlabeled (we won't call a compromised
        # host's vectors benign).
        agent_hits = hits_by_agent.get(agent_id)
        if not agent_hits or when is None:
            # Either none of this host's corroborating hits carried a `ts`
            # (no clock to match against) or this tick itself has no `ts`.
            # We know the host is dirty but can't pin co-occurrence -> unlabeled.
            ds.unlabeled_X.append(vec)
            continue
        # Malicious if a detector hit sits within the co-occurrence window
        # (both timestamps are on the same agent clock).
        near = any(abs(h - when) <= cooccurrence_seconds for h in agent_hits)
        if near:
            positive_by_agent.setdefault(agent_id, []).append(vec)
        else:
            ds.unlabeled_X.append(vec)

    # Deterministically downsample each host's per-class contributions so no
    # single host dominates either class. Each class has its own cap (benign is
    # tighter; positives are the scarcer class so the cap is more generous and
    # only clips a pathological single-host flood). A non-positive cap disables
    # downsampling for that class.
    rng = random.Random(seed)
    for label, by_agent, cap in (
        (0, benign_by_agent, max_benign_per_agent),
        (1, positive_by_agent, max_positive_per_agent),
    ):
        for agent_id in sorted(by_agent):
            vecs = by_agent[agent_id]
            if cap > 0 and len(vecs) > cap:
                idx = sorted(rng.sample(range(len(vecs)), cap))
                vecs = [vecs[i] for i in idx]
            for vec in vecs:
                ds.labeled_X.append(vec)
                ds.labeled_y.append(label)
    return ds


# --- pure-Python logistic regression primitives ----------------------------

def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


def _standardization(X: list[list[float]]) -> tuple[list[float], list[float]]:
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
    stds = [s if s > 1e-12 else 1.0 for s in stds]
    return means, stds


def _standardize(X, means, stds):
    return [[(row[j] - means[j]) / stds[j] for j in range(len(row))] for row in X]


def _train_logreg(
    X, y, *, sample_weight=None, seed=42, epochs=300, lr=0.3, l2=1e-3, batch_size=128
):
    rng = random.Random(seed)
    n = len(X)
    m = len(X[0])
    sw = sample_weight if sample_weight is not None else [1.0] * n
    w = [0.0] * m
    b = 0.0
    idx = list(range(n))
    for _ in range(epochs):
        rng.shuffle(idx)
        for start in range(0, n, batch_size):
            batch = idx[start:start + batch_size]
            grad_w = [0.0] * m
            grad_b = 0.0
            wsum = 0.0
            for i in batch:
                row = X[i]
                z = b
                for j in range(m):
                    z += w[j] * row[j]
                err = (_sigmoid(z) - y[i]) * sw[i]
                for j in range(m):
                    grad_w[j] += err * row[j]
                grad_b += err
                wsum += sw[i]
            denom = wsum if wsum > 0 else 1.0
            for j in range(m):
                w[j] -= lr * (grad_w[j] / denom + l2 * w[j])
            b -= lr * (grad_b / denom)
    return w, b


def _proba_std(row, w, b):
    z = b
    for j in range(len(w)):
        z += w[j] * row[j]
    return _sigmoid(z)


# A chosen threshold must classify at least this many points as positive on the
# calibration split, otherwise it's degenerate (e.g. equal to max prob → a
# single predicted positive that happens to be a TP gives a misleading
# precision of 1.0). Require a floor of predicted positives so the threshold
# reflects a real operating point.
MIN_PREDICTED_POSITIVE = 2


def _calibrate_threshold(probs, y, target_precision=0.9):
    """Pick an operating threshold on the calibration split.

    Prefers the highest-F1 threshold that clears ``target_precision`` AND
    predicts at least ``MIN_PREDICTED_POSITIVE`` positives (so a threshold
    equal to the max prob, which fires on a single point, can't win with a
    flattering precision). Falls back, in order, to:
      1. the best-precision threshold that still predicts enough positives,
      2. a score-distribution quantile of the predicted probabilities (a
         data-relative operating point), rather than a hardcoded 0.5 that's
         unrelated to this model's score scale.
    """
    candidates = sorted({round(p, 4) for p in probs})
    best_prec_t, best_prec = None, -1.0
    chosen_t, chosen_f1 = None, -1.0
    for t in candidates:
        tp = sum(1 for p, yi in zip(probs, y, strict=True) if p >= t and yi == 1)
        fp = sum(1 for p, yi in zip(probs, y, strict=True) if p >= t and yi == 0)
        fn = sum(1 for p, yi in zip(probs, y, strict=True) if p < t and yi == 1)
        pred_pos = tp + fp
        if pred_pos == 0:
            continue
        # Reject degenerate thresholds that fire on too few points.
        if pred_pos < MIN_PREDICTED_POSITIVE:
            continue
        prec = tp / (tp + fp)
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        if prec > best_prec:
            best_prec, best_prec_t = prec, t
        if prec >= target_precision:
            f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
            if f1 > chosen_f1:
                chosen_f1, chosen_t = f1, t
    if chosen_t is not None:
        return chosen_t
    if best_prec_t is not None:
        return best_prec_t
    # Score-distribution fallback: a quantile of the predicted probabilities,
    # so the operating point tracks THIS model's score scale instead of an
    # arbitrary 0.5. Use the 75th percentile of the probs (a conservative
    # positive cut) clamped into (0, 1).
    if probs:
        ordered = sorted(probs)
        q_idx = min(len(ordered) - 1, int(0.75 * (len(ordered) - 1)))
        q = ordered[q_idx]
        return min(0.999, max(0.001, round(q, 4)))
    return 0.5


def _evaluate(probs, y, threshold):
    tp = sum(1 for p, yi in zip(probs, y, strict=True) if p >= threshold and yi == 1)
    fp = sum(1 for p, yi in zip(probs, y, strict=True) if p >= threshold and yi == 0)
    tn = sum(1 for p, yi in zip(probs, y, strict=True) if p < threshold and yi == 0)
    fn = sum(1 for p, yi in zip(probs, y, strict=True) if p < threshold and yi == 1)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / len(y) if y else 0.0
    # Balanced accuracy = mean of per-class recall (TPR and TNR). Unlike plain
    # accuracy it can't be gamed by predicting the majority class, so it's the
    # round-selection metric: our labeled set is heavily benign-skewed (benign
    # capped ~4/agent vs positives ~64/agent), and plain accuracy would reward
    # eroding recall on the security-relevant positives.
    tnr = tn / (tn + fp) if (tn + fp) else 0.0
    balanced_accuracy = (recall + tnr) / 2
    return {
        'precision': precision,
        'recall': recall,
        'fpr': fpr,
        'accuracy': accuracy,
        'balanced_accuracy': balanced_accuracy,
    }


# A 3-way split needs at least this many points of EACH class in EACH of the
# train / val / test partitions to yield a metric that means anything. Below
# it we still train (operators asked for a candidate), but flag the metrics as
# unreliable rather than emit e.g. a 0.0 precision that looks like a real score.
MIN_PER_CLASS_PER_SPLIT = 2

# Pseudo-labels added per class per self-training round. Capping per class
# preserves the labeled class balance and bounds confirmation-bias runaway
# (one round can't dump hundreds of same-class pseudo-labels onto the boundary).
MAX_PSEUDO_PER_CLASS_PER_ROUND = 8


def _stratified_3way(
    labeled_X: list[list[float]],
    labeled_y: list[int],
    *,
    seed: int,
) -> tuple[list[int], list[int], list[int], bool]:
    """Deterministic stratified train/val/test index split.

    Splits each class independently (~60/20/20) so all three partitions
    contain both classes whenever the class is large enough. Returns
    ``(train_idx, val_idx, test_idx, reliable)`` where ``reliable`` is False
    when any class is too small to put ``MIN_PER_CLASS_PER_SPLIT`` examples in
    every partition (the metrics computed on such a split are not trustworthy).
    """
    rng = random.Random(seed + 1)
    pos = [i for i, yi in enumerate(labeled_y) if yi == 1]
    neg = [i for i, yi in enumerate(labeled_y) if yi == 0]
    train_idx: list[int] = []
    val_idx: list[int] = []
    test_idx: list[int] = []
    reliable = True
    for group in (pos, neg):
        idx = list(group)
        rng.shuffle(idx)
        n = len(idx)
        # Carve val/test off first so each gets at least one point even for a
        # small class; the remainder trains. Round so val/test are ~20% each.
        n_val = max(1, int(round(0.2 * n)))
        n_test = max(1, int(round(0.2 * n)))
        # Never starve the training split.
        if n_val + n_test >= n:
            n_val = max(1, n // 3)
            n_test = max(1, n // 3)
        val_g = idx[:n_val]
        test_g = idx[n_val:n_val + n_test]
        train_g = idx[n_val + n_test:]
        if (
            len(train_g) < MIN_PER_CLASS_PER_SPLIT
            or len(val_g) < MIN_PER_CLASS_PER_SPLIT
            or len(test_g) < MIN_PER_CLASS_PER_SPLIT
        ):
            reliable = False
        train_idx += train_g
        val_idx += val_g
        test_idx += test_g
    train_idx.sort()
    val_idx.sort()
    test_idx.sort()
    return train_idx, val_idx, test_idx, reliable


def semi_supervised_train(
    ds: Dataset,
    *,
    seed: int = 42,
    rounds: int = 2,
    pseudo_hi: float = 0.85,
    pseudo_lo: float = 0.15,
    target_precision: float = 0.9,
    max_pseudo_per_class_per_round: int = MAX_PSEUDO_PER_CLASS_PER_ROUND,
    pseudo_weight: float = 0.5,
) -> tuple[dict, dict]:
    """Self-training logreg with an honest 3-way split. Returns (content, metrics).

    Raises ``InsufficientLabelsError`` if corroboration produced too few
    labels. Deterministic for a fixed seed + dataset.

    The labeled set is split THREE ways (stratified): the model is *fit* on
    train, its threshold *calibrated* on val, and metrics *reported* on a test
    split that is never touched by fitting or calibration (so the reported
    precision/recall aren't optimistically biased by training on the same data
    they're scored on).

    Self-training folds the unlabeled pool in via high-confidence pseudo-labels,
    but each round is *selected* against the held-out VALIDATION split: we keep
    the best round and roll back if a round regresses validation accuracy
    (confirmation-bias runaway no longer silently ships). The test split is
    never consulted for model selection — only the frozen selected round is
    scored on it for the reported metrics, so they aren't optimistically biased.
    Pseudo-labels are capped per class per round and down-weighted
    (``pseudo_weight``) so they sharpen rather than dominate the sparse
    corroborated boundary.

    When the labeled set is too small to populate every split with
    ``MIN_PER_CLASS_PER_SPLIT`` examples per class, metrics are flagged
    ``reliable: False`` rather than reported as if they were trustworthy.
    """
    if ds.n_positive < MIN_POSITIVE or ds.n_negative < MIN_NEGATIVE:
        raise InsufficientLabelsError(ds.n_positive, ds.n_negative)

    train_i, val_i, test_i, reliable = _stratified_3way(
        ds.labeled_X, ds.labeled_y, seed=seed
    )
    train_X = [ds.labeled_X[i] for i in train_i]
    train_y = [ds.labeled_y[i] for i in train_i]
    val_X = [ds.labeled_X[i] for i in val_i]
    val_y = [ds.labeled_y[i] for i in val_i]
    test_X = [ds.labeled_X[i] for i in test_i]
    test_y = [ds.labeled_y[i] for i in test_i]

    # Standardization is computed once on the labeled training split and held
    # fixed across self-training rounds (pseudo-labels must not shift the
    # feature scaling out from under the calibrated threshold).
    means, stds = _standardization(train_X)
    train_std = _standardize(train_X, means, stds)
    val_std = _standardize(val_X, means, stds)
    test_std = _standardize(test_X, means, stds)
    unlabeled_std = _standardize(ds.unlabeled_X, means, stds) if ds.unlabeled_X else []

    def _fit_and_select(aug_X, aug_y, aug_sw):
        """Fit + calibrate, then score on VALIDATION for model selection.

        Selection (keep-best / rollback) must run off the validation split so
        the held-out test split stays untouched by fitting *or* selection —
        otherwise model selection on the test set would optimistically bias the
        reported metrics. The threshold is calibrated on val too; the reported
        test metrics are computed once, only for the frozen selected round.
        """
        w, b = _train_logreg(aug_X, aug_y, sample_weight=aug_sw, seed=seed)
        vp = [_proba_std(row, w, b) for row in val_std]
        thr = _calibrate_threshold(vp, val_y, target_precision)
        val_metrics = _evaluate(vp, val_y, thr)
        return w, b, thr, val_metrics

    # Round 0: corroborated labels only — the trustworthy baseline every
    # self-training round must beat (on validation BALANCED accuracy) to be
    # kept. Plain accuracy is class-imbalance-biased here (benign-skewed
    # labels), so a round that erodes recall on positives could still win on
    # accuracy; balanced accuracy guards the security-relevant positives.
    base_w, base_b, base_thr, base_val_metrics = _fit_and_select(
        train_std, train_y, [1.0] * len(train_std)
    )
    best = {
        'w': base_w, 'b': base_b, 'threshold': base_thr,
        'val_metrics': base_val_metrics, 'pseudo_used': 0, 'round': 0,
    }
    rounds_log: list[dict] = [{
        'round': 0, 'pseudo_used': 0,
        'val_accuracy': round(base_val_metrics['accuracy'], 4),
        'val_balanced_accuracy': round(base_val_metrics['balanced_accuracy'], 4),
        'kept': True,
    }]

    w, b = base_w, base_b
    for r in range(1, max(0, rounds) + 1):
        if not unlabeled_std:
            break
        # Score the unlabeled pool with the current model, then take only the
        # most-confident points, capped PER CLASS to preserve balance.
        pos_cands: list[tuple[float, list[float]]] = []
        neg_cands: list[tuple[float, list[float]]] = []
        for row in unlabeled_std:
            p = _proba_std(row, w, b)
            if p >= pseudo_hi:
                pos_cands.append((p, row))
            elif p <= pseudo_lo:
                neg_cands.append((p, row))
        pos_cands.sort(key=lambda t: t[0], reverse=True)
        neg_cands.sort(key=lambda t: t[0])
        pos_cands = pos_cands[:max_pseudo_per_class_per_round]
        neg_cands = neg_cands[:max_pseudo_per_class_per_round]
        pseudo_used = len(pos_cands) + len(neg_cands)
        if pseudo_used == 0:
            break
        aug_X = list(train_std)
        aug_y = list(train_y)
        aug_sw = [1.0] * len(train_std)
        for _, row in pos_cands:
            aug_X.append(row)
            aug_y.append(1)
            aug_sw.append(pseudo_weight)
        for _, row in neg_cands:
            aug_X.append(row)
            aug_y.append(0)
            aug_sw.append(pseudo_weight)
        w, b, thr, val_metrics = _fit_and_select(aug_X, aug_y, aug_sw)
        # Keep this round only if it does not regress held-out VALIDATION
        # BALANCED accuracy (rollback guards against confirmation-bias runaway,
        # and the balance-aware metric stops a benign-skewed round from winning
        # by trading away recall). The test split is never consulted here.
        kept = (
            val_metrics['balanced_accuracy'] >= best['val_metrics']['balanced_accuracy']
        )
        rounds_log.append({
            'round': r, 'pseudo_used': pseudo_used,
            'val_accuracy': round(val_metrics['accuracy'], 4),
            'val_balanced_accuracy': round(val_metrics['balanced_accuracy'], 4),
            'kept': kept,
        })
        if kept:
            best = {
                'w': w, 'b': b, 'threshold': thr,
                'val_metrics': val_metrics, 'pseudo_used': pseudo_used, 'round': r,
            }
        else:
            # Roll back to the best model for the next round's scoring.
            w, b = best['w'], best['b']

    # The selected round is now frozen — only NOW do we touch the test split to
    # compute the reported metrics, so they're not biased by model selection.
    test_probs = [_proba_std(row, best['w'], best['b']) for row in test_std]
    test_metrics = _evaluate(test_probs, test_y, best['threshold'])

    content = {
        'feature_names': FEATURE_NAMES,
        'weights': best['w'],
        'bias': best['b'],
        'feature_means': means,
        'feature_stds': stds,
        'threshold': best['threshold'],
    }
    metrics = {
        **test_metrics,
        'threshold': best['threshold'],
        'reliable': reliable,
        'metrics_split': 'test',
        'val_accuracy': round(best['val_metrics']['accuracy'], 4),
        'val_balanced_accuracy': round(best['val_metrics']['balanced_accuracy'], 4),
        'n_labeled': len(ds.labeled_X),
        'n_positive': ds.n_positive,
        'n_negative': ds.n_negative,
        'n_unlabeled': len(ds.unlabeled_X),
        'n_train': len(train_X),
        'n_val': len(val_X),
        'n_test': len(test_X),
        'pseudo_labeled_used': best['pseudo_used'],
        'best_round': best['round'],
        'rounds': rounds_log,
        'seed': seed,
        'label_policy': 'ioa_ioc_cooccurrence',
        'generated_at': int(dt.datetime.now(dt.UTC).timestamp()),
    }
    return content, metrics


def canonical_json(content: dict) -> bytes:
    """Canonical (sorted-key, compact) JSON bytes — the checksum/serve target.

    The agent endpoint serves exactly these bytes and the updater verifies
    their sha256, so the on-the-wire body must match what `canonical_sha256`
    hashes.
    """
    return json.dumps(content, sort_keys=True, separators=(',', ':')).encode('utf-8')


def canonical_sha256(content: dict) -> str:
    """sha256 of the canonical JSON form — the agent updater's checksum target."""
    return hashlib.sha256(canonical_json(content)).hexdigest()


def retrain(
    db: Session,
    org_id: int,
    *,
    window_hours: int = 30 * 24,
    cooccurrence_seconds: int = 300,
    seed: int = 42,
    now: dt.datetime | None = None,
) -> tuple[dict, str, dict, Dataset]:
    """End-to-end: build dataset -> self-train -> (content, sha256, metrics, ds)."""
    ds = build_dataset(
        db, org_id, window_hours=window_hours,
        cooccurrence_seconds=cooccurrence_seconds, now=now, seed=seed,
    )
    content, metrics = semi_supervised_train(ds, seed=seed)
    return content, canonical_sha256(content), metrics, ds


__all__ = [
    'FEATURE_NAMES', 'Dataset', 'InsufficientLabelsError',
    'build_dataset', 'semi_supervised_train', 'canonical_sha256', 'retrain',
]
