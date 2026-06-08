"""Semi-supervised retraining of the detector model from corroborated telemetry.

Covers the corroboration-based labeller (`build_dataset`), the self-training
loop, the safety guard (refuse to train on too-few labels), and the registry
endpoints (retrain -> candidate, gated promote, agent distribution of the
active model).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import uuid
from pathlib import Path

from apps.backend.app.db.models import Alert, Organization
from apps.backend.app.services import retrain

ORG = {'X-Org-Token': 'test-org-token'}

# A fixed base epoch so co-occurrence windows are deterministic.
BASE_TS = 1_700_000_000


def _enroll(client, hostname: str) -> str:
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': hostname, 'os': 'linux'},
    )
    return r.json()['agent_id']


def _org_id(db) -> int:
    return db.query(Organization).first().id


def _features(malicious: bool) -> dict:
    """Security signals high for the bad class, ~0 for the clean class.

    Environmental features (proc_count/cpu/mem) carry no label signal, matching
    how the production model is meant to behave.
    """
    if malicious:
        sec = {
            'suspicious_names': 3, 'kernel_anomalies': 2, 'masquerade_count': 2,
            'encoded_cmdline_count': 2, 'suspicious_parent_pairs': 2,
            'persistence_count': 1, 'exec_from_unusual_path': 2,
            'external_listen_ports': 1, 'unusual_ports': 1,
        }
    else:
        sec = {}
    feats = {name: 0.0 for name in retrain.FEATURE_NAMES}
    feats.update(sec)
    feats['proc_count'] = 200.0
    feats['avg_cpu'] = 40.0
    feats['avg_mem'] = 50.0
    feats['os_linux'] = 1.0
    return feats


def _insert(
    db, org_id, agent_id, kind, ts, *, features=None, severity='info',
    received_at=None,
):
    kwargs = {}
    if received_at is not None:
        kwargs['received_at'] = received_at
    db.add(Alert(
        org_id=org_id, agent_id=agent_id, idempotency_key=str(uuid.uuid4()),
        kind=kind, severity=severity, ts=ts,
        payload={'features': features} if features is not None else {},
        **kwargs,
    ))
    db.commit()


def _seed_labeled_corpus(
    client, db, *, n_pos=12, n_neg=12, n_unlabeled=6, benign_per_host=None
):
    """Build a corpus that yields n_pos positives, n_neg negatives, n_unlabeled.

    - 'dirty' agent: an IOA hit at BASE_TS; inference ticks within 300s are
      positive, ticks far away are unlabeled.
    - 'clean-*' agents: no detector hits at all -> every inference tick is
      benign. Negatives are spread across several clean hosts because
      ``build_dataset`` caps benign contributions PER AGENT
      (``MAX_BENIGN_PER_AGENT``) so one clean host can't flood the benign
      class; ``benign_per_host`` controls how many each host emits (default:
      the cap, so no clean host is itself downsampled).

    Returns ``(org_id, dirty, clean_agent_ids)``.
    """
    per_host = benign_per_host or retrain.MAX_BENIGN_PER_AGENT
    dirty = _enroll(client, 'dirty')
    org_id = _org_id(db)

    _insert(db, org_id, dirty, 'ioa', BASE_TS, severity='high')
    for i in range(n_pos):
        _insert(db, org_id, dirty, 'inference', BASE_TS + i * 10,
                features=_features(True))
    for i in range(n_unlabeled):
        # Far from any hit on the dirty host -> ambiguous -> unlabeled.
        _insert(db, org_id, dirty, 'inference', BASE_TS + 100_000 + i * 10,
                features=_features(False))

    clean_agents: list[str] = []
    remaining = n_neg
    host_no = 0
    while remaining > 0:
        clean = _enroll(client, f'clean-{host_no}')
        clean_agents.append(clean)
        emit = min(per_host, remaining)
        for i in range(emit):
            _insert(db, org_id, clean, 'inference', BASE_TS + i * 10,
                    features=_features(False))
        remaining -= emit
        host_no += 1
    return org_id, dirty, clean_agents


# --- labeller --------------------------------------------------------------

def test_feature_names_match_shipped_weights():
    """The service's feature order must match the deployed model artifact."""
    weights_path = Path('apps/agent/models/weights.json')
    shipped = json.loads(weights_path.read_text())['feature_names']
    assert retrain.FEATURE_NAMES == shipped


def test_build_dataset_labels_by_cooccurrence(client, db_session):
    org_id, dirty, clean = _seed_labeled_corpus(
        client, db_session, n_pos=5, n_neg=4, n_unlabeled=3
    )
    ds = retrain.build_dataset(db_session, org_id, cooccurrence_seconds=300)
    assert ds.n_positive == 5      # dirty ticks within 300s of the IOA hit
    assert ds.n_negative == 4      # clean host, no hits
    assert len(ds.unlabeled_X) == 3  # dirty ticks far from any hit


def test_build_dataset_window_excludes_old(client, db_session):
    agent = _enroll(client, 'a')
    org_id = _org_id(db_session)
    _insert(db_session, org_id, agent, 'inference', BASE_TS, features=_features(False))
    # Window of 0 hours -> cutoff is "now", and received_at is "now"; widen
    # via a tiny window and a far-future `now` to prove the cutoff filters.
    future = dt.datetime.now(dt.UTC).replace(tzinfo=None) + dt.timedelta(days=400)
    ds = retrain.build_dataset(db_session, org_id, window_hours=24, now=future)
    assert len(ds.labeled_X) == 0 and len(ds.unlabeled_X) == 0


# --- training --------------------------------------------------------------

def test_semi_supervised_train_is_deterministic_and_separates(client, db_session):
    org_id, *_ = _seed_labeled_corpus(client, db_session)
    ds = retrain.build_dataset(db_session, org_id)
    c1, m1 = retrain.semi_supervised_train(ds, seed=7)
    c2, m2 = retrain.semi_supervised_train(ds, seed=7)
    assert c1 == c2                          # deterministic for a fixed seed
    assert c1['feature_names'] == retrain.FEATURE_NAMES
    assert len(c1['weights']) == len(retrain.FEATURE_NAMES)
    assert 0.0 < c1['threshold'] < 1.0
    # The classes are linearly separable by construction -> strong metrics.
    assert m1['precision'] >= 0.9
    assert m1['recall'] >= 0.5
    # A security feature must outweigh the noise env feature proc_count.
    w = dict(zip(c1['feature_names'], c1['weights'], strict=True))
    assert abs(w['suspicious_names']) > abs(w['proc_count'])


def test_insufficient_labels_raises():
    ds = retrain.Dataset(labeled_X=[[0.0]] * 3, labeled_y=[1, 0, 1])
    try:
        retrain.semi_supervised_train(ds)
        raise AssertionError('expected InsufficientLabelsError')
    except retrain.InsufficientLabelsError as e:
        assert e.n_positive == 2 and e.n_negative == 1


def test_canonical_sha256_stable():
    content = {'b': 2, 'a': [1, 2, 3]}
    assert retrain.canonical_sha256(content) == retrain.canonical_sha256(dict(content))


def test_build_dataset_train_is_deterministic_across_runs(client, db_session):
    """Finding 1: two build_dataset+train cycles on the same data + seed yield

    byte-identical artifacts. The dataset query now has a deterministic
    ORDER BY so the benign rng.sample selection and the labeled append order
    don't depend on the DB's arbitrary row order (Postgres). Without the
    order_by this can diverge run-to-run; with it the sha256 is stable.
    """
    org_id, *_ = _seed_labeled_corpus(
        client, db_session, n_pos=12, n_neg=20, n_unlabeled=8,
        benign_per_host=10,  # > MAX_BENIGN_PER_AGENT so rng.sample actually runs
    )
    ds1 = retrain.build_dataset(db_session, org_id, seed=7)
    ds2 = retrain.build_dataset(db_session, org_id, seed=7)
    # Same vectors in the same order regardless of DB row order.
    assert ds1.labeled_X == ds2.labeled_X
    assert ds1.labeled_y == ds2.labeled_y
    c1, _ = retrain.semi_supervised_train(ds1, seed=7)
    c2, _ = retrain.semi_supervised_train(ds2, seed=7)
    assert retrain.canonical_sha256(c1) == retrain.canonical_sha256(c2)


def test_model_selection_uses_validation_not_test(client, db_session):
    """Finding 2: keep-best/rollback is driven off the validation split.

    The per-round log records the validation selection criterion (finding 12:
    balanced accuracy, not plain accuracy) and never a test metric, and the
    reported metrics are flagged as the test split. Selecting on test would
    optimistically bias the reported numbers.
    """
    org_id, *_ = _seed_labeled_corpus(client, db_session, n_unlabeled=40)
    ds = retrain.build_dataset(db_session, org_id)
    _, m = retrain.semi_supervised_train(ds, seed=7, rounds=2)
    assert m['metrics_split'] == 'test'
    assert 'val_accuracy' in m
    assert 'val_balanced_accuracy' in m
    for entry in m['rounds']:
        assert 'val_accuracy' in entry
        assert 'val_balanced_accuracy' in entry
        assert 'test_accuracy' not in entry
    # The kept round is the one with the best validation BALANCED accuracy seen
    # so far — the class-imbalance-robust selection metric (finding 12).
    kept_rounds = [e for e in m['rounds'] if e['kept']]
    best_val = max(e['val_balanced_accuracy'] for e in kept_rounds)
    selected = next(e for e in m['rounds'] if e['round'] == m['best_round'])
    assert selected['val_balanced_accuracy'] == best_val


def test_three_way_split_reports_metrics_on_test(client, db_session):
    """Finding 3: metrics come from the untouched test split, not val.

    The split is 3-way and stratified, so n_train + n_val + n_test == n_labeled
    and a 'test' metrics split is recorded.
    """
    org_id, *_ = _seed_labeled_corpus(client, db_session)
    ds = retrain.build_dataset(db_session, org_id)
    _, m = retrain.semi_supervised_train(ds, seed=7)
    assert m['metrics_split'] == 'test'
    assert m['n_train'] + m['n_val'] + m['n_test'] == m['n_labeled']
    assert m['n_train'] > 0 and m['n_val'] > 0 and m['n_test'] > 0
    assert m['reliable'] is True


def test_evaluate_reports_balanced_accuracy():
    """Finding 12: `_evaluate` exposes balanced accuracy (mean of TPR and TNR),
    which unlike plain accuracy is not gamed by predicting the majority class.
    """
    # Heavily imbalanced: 8 negatives, 2 positives. A model that predicts the
    # majority (all benign) scores 0.8 accuracy but 0.5 balanced accuracy.
    probs = [0.1] * 10  # all below threshold -> all predicted negative
    y = [0] * 8 + [1] * 2
    m = retrain._evaluate(probs, y, threshold=0.5)
    assert m['accuracy'] == 0.8
    assert m['balanced_accuracy'] == 0.5  # TNR=1.0, TPR=0.0 -> 0.5
    # A perfect classifier scores 1.0 on both.
    probs2 = [0.1] * 8 + [0.9] * 2
    m2 = retrain._evaluate(probs2, y, threshold=0.5)
    assert m2['accuracy'] == 1.0
    assert m2['balanced_accuracy'] == 1.0


def test_stratified_split_is_balanced_and_reliable():
    """Finding 7: every partition holds both classes; flag reflects size."""
    y = [1] * 12 + [0] * 12
    X = [[float(i)] for i in range(24)]
    tr, va, te, reliable = retrain._stratified_3way(X, y, seed=7)
    # Disjoint, exhaustive partition.
    assert sorted(tr + va + te) == list(range(24))
    # Both classes present in each partition.
    for part in (tr, va, te):
        labels = {y[i] for i in part}
        assert labels == {0, 1}
    assert reliable is True


def test_stratified_split_flags_unreliable_when_class_too_small():
    """Finding 7: a class too small to fill every split -> reliable False."""
    # 3 positives can't put >= MIN_PER_CLASS_PER_SPLIT (2) in each of 3 splits.
    y = [1, 1, 1] + [0] * 12
    X = [[float(i)] for i in range(len(y))]
    _, _, _, reliable = retrain._stratified_3way(X, y, seed=7)
    assert reliable is False


def test_self_training_records_rounds_and_keeps_best(client, db_session):
    """Finding 4: per-round decisions recorded; pseudo-label count bounded."""
    org_id, *_ = _seed_labeled_corpus(client, db_session, n_unlabeled=40)
    ds = retrain.build_dataset(db_session, org_id)
    _, m = retrain.semi_supervised_train(ds, seed=7, rounds=2)
    assert 'rounds' in m and m['rounds'][0]['round'] == 0
    for entry in m['rounds']:
        # Selection is on the VALIDATION split (finding 2), so the per-round
        # log records val_accuracy, not the test metric it's reported on.
        assert 'kept' in entry and 'val_accuracy' in entry
        assert 'test_accuracy' not in entry
    # Pseudo-labels are capped per class per round.
    for entry in m['rounds'][1:]:
        assert entry['pseudo_used'] <= 2 * retrain.MAX_PSEUDO_PER_CLASS_PER_ROUND
    best_round = m['best_round']
    assert any(e['round'] == best_round and e['kept'] for e in m['rounds'])


def test_self_training_rolls_back_regression(client, db_session):
    """Finding 4: the kept model never regresses the round-0 val baseline.

    Selection is on validation BALANCED accuracy (finding 12), so the kept
    round's val_balanced_accuracy is monotone vs round 0; the reported test
    ``accuracy`` is the frozen selected round scored on the untouched test
    split.
    """
    org_id, *_ = _seed_labeled_corpus(client, db_session, n_unlabeled=30)
    ds = retrain.build_dataset(db_session, org_id)
    _, m = retrain.semi_supervised_train(ds, seed=7, rounds=3)
    baseline = next(
        e for e in m['rounds'] if e['round'] == 0
    )['val_balanced_accuracy']
    kept = next(e for e in m['rounds'] if e['round'] == m['best_round'])
    assert kept['val_balanced_accuracy'] >= baseline


def test_cooccurrence_uses_agent_ts_not_received_at(client, db_session):
    """Finding 6: inference ticks lacking agent `ts` are never corroborated."""
    dirty = _enroll(client, 'noisy')
    org_id = _org_id(db_session)
    _insert(db_session, org_id, dirty, 'ioa', BASE_TS, severity='high')
    # Inference tick WITH ts inside the window -> positive.
    _insert(db_session, org_id, dirty, 'inference', BASE_TS + 5,
            features=_features(True))
    # Inference tick WITHOUT ts on the same noisy host -> unlabeled (cannot
    # corroborate without a shared clock).
    _insert(db_session, org_id, dirty, 'inference', None,
            features=_features(True))
    ds = retrain.build_dataset(db_session, org_id, cooccurrence_seconds=300)
    assert ds.n_positive == 1
    assert len(ds.unlabeled_X) == 1


def test_corroborating_hit_without_ts_makes_host_unlabeled_not_benign(client, db_session):
    """Labeling defect fix: a corroborating hit lacking `ts` can't anchor a

    co-occurrence window, but it still proves the host is NOT clean. Such a
    host must contribute ZERO benign labels and its inference ticks go to the
    unlabeled pool — never the confident-benign pool, which would teach the
    model that a compromised host's vectors are benign (the dangerous inverse
    of ground truth).
    """
    agent = _enroll(client, 'hitless')
    org_id = _org_id(db_session)
    _insert(db_session, org_id, agent, 'ioa', None, severity='high')  # no ts
    for i in range(3):
        _insert(db_session, org_id, agent, 'inference', BASE_TS + i * 10,
                features=_features(False))
    ds = retrain.build_dataset(db_session, org_id, cooccurrence_seconds=300)
    # Host fired a corroborating hit -> not clean -> no benign labels, and its
    # ticks are unlabeled (can't pin co-occurrence without a hit `ts`).
    assert ds.n_positive == 0
    assert ds.n_negative == 0
    assert len(ds.unlabeled_X) == 3


def test_clean_host_with_no_corroborating_hit_still_benign(client, db_session):
    """Regression: a truly clean host (NO corroborating hit of any kind) still

    contributes benign labels as before, subject to the per-agent cap.
    """
    agent = _enroll(client, 'spotless')
    org_id = _org_id(db_session)
    for i in range(3):
        _insert(db_session, org_id, agent, 'inference', BASE_TS + i * 10,
                features=_features(False))
    ds = retrain.build_dataset(db_session, org_id, cooccurrence_seconds=300)
    assert ds.n_positive == 0
    assert ds.n_negative == 3
    assert len(ds.unlabeled_X) == 0


def test_boundary_hit_just_below_window_still_corroborates(client, db_session):
    """Finding 5: a corroborating hit received just before the cutoff still

    corroborates a boundary inference tick. The hit load uses a widened lower
    bound (cutoff - cooccurrence_seconds), so a hit received slightly before
    the boundary tick isn't dropped and the tick is correctly labeled
    malicious instead of being mislabeled.
    """
    agent = _enroll(client, 'edge')
    org_id = _org_id(db_session)
    now = dt.datetime.now(dt.UTC).replace(tzinfo=None)
    window_hours = 24
    cutoff = now - dt.timedelta(hours=window_hours)
    cooc = 300

    # The hit's server-side received_at lands just BELOW the cutoff (it would
    # be excluded by a strict received_at >= cutoff filter) but its agent `ts`
    # is within `cooc` seconds of the inference tick.
    hit_received = cutoff - dt.timedelta(seconds=cooc // 2)
    tick_received = cutoff + dt.timedelta(seconds=1)  # inside the tick window
    _insert(db_session, org_id, agent, 'ioa', BASE_TS, severity='high',
            received_at=hit_received)
    _insert(db_session, org_id, agent, 'inference', BASE_TS + cooc - 1,
            features=_features(True), received_at=tick_received)

    ds = retrain.build_dataset(
        db_session, org_id, window_hours=window_hours,
        cooccurrence_seconds=cooc, now=now,
    )
    # The widened hit load lets the boundary tick corroborate -> positive.
    assert ds.n_positive == 1
    assert ds.n_negative == 0
    assert len(ds.unlabeled_X) == 0


def test_benign_capped_per_agent(client, db_session):
    """Finding 5: one clean host can't flood the benign class."""
    clean = _enroll(client, 'flood')
    org_id = _org_id(db_session)
    for i in range(100):
        _insert(db_session, org_id, clean, 'inference', BASE_TS + i * 10,
                features=_features(False))
    ds = retrain.build_dataset(db_session, org_id, max_benign_per_agent=4)
    assert ds.n_negative == 4
    # Deterministic for a fixed seed.
    ds2 = retrain.build_dataset(db_session, org_id, max_benign_per_agent=4)
    assert ds.labeled_X == ds2.labeled_X


def test_positives_capped_per_agent(client, db_session):
    """Finding 19b: one compromised host can't flood the positive class either."""
    dirty = _enroll(client, 'flood-pos')
    org_id = _org_id(db_session)
    _insert(db_session, org_id, dirty, 'ioa', BASE_TS, severity='high')
    # 100 co-occurring inference ticks (all within 300s of the IOA hit).
    for i in range(100):
        _insert(db_session, org_id, dirty, 'inference', BASE_TS + i,
                features=_features(True))
    ds = retrain.build_dataset(db_session, org_id, max_positive_per_agent=5)
    assert ds.n_positive == 5
    # Deterministic for a fixed seed.
    ds2 = retrain.build_dataset(db_session, org_id, max_positive_per_agent=5)
    assert ds.labeled_X == ds2.labeled_X


# --- endpoints -------------------------------------------------------------

def test_retrain_endpoint_creates_candidate(client, db_session):
    _seed_labeled_corpus(client, db_session)
    r = client.post('/v1/admin/models/retrain', json={}, headers=ORG)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body['n_positive'] >= retrain.MIN_POSITIVE
    assert body['n_negative'] >= retrain.MIN_NEGATIVE
    art = body['artifact']
    assert art['status'] == 'candidate'
    assert len(art['sha256']) == 64
    assert art['metrics']['label_policy'] == 'ioa_ioc_cooccurrence'

    # Audited, and NOT yet served to agents (still a candidate).
    assert client.get('/v1/admin/audit?action=model.retrain', headers=ORG).json()['total'] == 1
    listing = client.get('/v1/admin/models', headers=ORG).json()
    assert listing['total'] == 1 and listing['active_id'] is None


def test_retrain_insufficient_labels_422(client, db_session):
    agent = _enroll(client, 'lonely')
    org_id = _org_id(db_session)
    _insert(db_session, org_id, agent, 'inference', BASE_TS, features=_features(False))
    r = client.post('/v1/admin/models/retrain', json={}, headers=ORG)
    assert r.status_code == 422
    assert r.json()['detail']['error'] == 'insufficient_labels'


def test_promote_and_agent_distribution(client, db_session):
    _seed_labeled_corpus(client, db_session)
    agent_id = _enroll(client, 'puller')
    key = None
    # Re-enroll to capture the api key for the agent-facing fetch.
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'puller2', 'os': 'linux'},
    )
    agent_id, key = r.json()['agent_id'], r.json()['api_key']
    hdr = {'X-API-Key': key}

    # Before any active model, the agent gets 404 (keeps its bundled model).
    assert client.get(f'/v1/agents/{agent_id}/model', headers=hdr).status_code == 404

    art = client.post('/v1/admin/models/retrain', json={}, headers=ORG).json()['artifact']
    # Candidate isn't served yet.
    assert client.get(f'/v1/agents/{agent_id}/model', headers=hdr).status_code == 404

    p = client.post(f'/v1/admin/models/{art["id"]}/promote', json={}, headers=ORG)
    assert p.status_code == 200 and p.json()['status'] == 'active'
    assert client.get('/v1/admin/models', headers=ORG).json()['active_id'] == art['id']
    assert client.get('/v1/admin/audit?action=model.promote', headers=ORG).json()['total'] == 1

    # Now the agent receives the active model, with the sha256 as a strong ETag.
    served = client.get(f'/v1/agents/{agent_id}/model', headers=hdr)
    assert served.status_code == 200
    assert served.headers['ETag'].strip('"') == art['sha256']
    content = served.json()
    assert content['feature_names'] == retrain.FEATURE_NAMES
    assert len(content['weights']) == len(retrain.FEATURE_NAMES)
    # Finding 8: the EXACT served bytes must hash to the ETag == stored sha256,
    # so the agent's checksum verification is sound (FastAPI's default JSON
    # re-encoding would otherwise differ from the canonical hashed form).
    body_sha = hashlib.sha256(served.content).hexdigest()
    assert body_sha == served.headers['ETag'].strip('"') == art['sha256']

    # If-None-Match short-circuits to 304.
    cached = client.get(
        f'/v1/agents/{agent_id}/model',
        headers={**hdr, 'If-None-Match': art['sha256']},
    )
    assert cached.status_code == 304


def test_served_body_hash_matches_etag(client, db_session):
    """Finding 3: sha256(served body) == ETag, so the response is self-

    consistent and the agent's checksum verification passes regardless of any
    JSONB float round-trip. We assert the ETag is derived from the served
    bytes (not blindly echoing a stored value that could diverge under
    Postgres normalization).
    """
    _seed_labeled_corpus(client, db_session)
    r = client.post(
        '/v1/agents/enroll',
        json={'org_token': 'test-org-token', 'hostname': 'verifier', 'os': 'linux'},
    )
    agent_id, key = r.json()['agent_id'], r.json()['api_key']
    hdr = {'X-API-Key': key}

    art = client.post('/v1/admin/models/retrain', json={}, headers=ORG).json()['artifact']
    client.post(f'/v1/admin/models/{art["id"]}/promote', json={}, headers=ORG)

    served = client.get(f'/v1/agents/{agent_id}/model', headers=hdr)
    assert served.status_code == 200
    etag = served.headers['ETag'].strip('"')
    assert hashlib.sha256(served.content).hexdigest() == etag
    # The ETag also round-trips for conditional GETs against the served bytes.
    cached = client.get(
        f'/v1/agents/{agent_id}/model', headers={**hdr, 'If-None-Match': etag}
    )
    assert cached.status_code == 304


def test_canonical_json_stable_across_dict_round_trip():
    """Finding 3 regression: canonical_json is stable across a dict round-trip,

    so re-serializing parsed content yields identical bytes (and thus the same
    served-body hash). Floats are emitted in a stable repr.
    """
    content = {
        'weights': [0.123456789, -1.0, 2.5, 0.0],
        'bias': -0.5,
        'threshold': 0.875,
        'feature_means': [10.0, 0.0],
        'feature_stds': [1.5, 1.0],
        'feature_names': ['a', 'b'],
    }
    b1 = retrain.canonical_json(content)
    # Round-trip through JSON parsing (mimicking a JSONB read) and re-serialize.
    b2 = retrain.canonical_json(json.loads(b1.decode('utf-8')))
    assert b1 == b2
    assert hashlib.sha256(b1).hexdigest() == hashlib.sha256(b2).hexdigest()


def test_promote_archives_prior_active(client, db_session):
    _seed_labeled_corpus(client, db_session)
    a1 = client.post('/v1/admin/models/retrain', json={}, headers=ORG).json()['artifact']
    a2 = client.post('/v1/admin/models/retrain', json={'seed': 99}, headers=ORG).json()['artifact']
    client.post(f'/v1/admin/models/{a1["id"]}/promote', json={}, headers=ORG)
    client.post(f'/v1/admin/models/{a2["id"]}/promote', json={}, headers=ORG)

    listing = client.get('/v1/admin/models', headers=ORG).json()
    assert listing['active_id'] == a2['id']
    statuses = {item['id']: item['status'] for item in listing['items']}
    assert statuses[a1['id']] == 'archived'   # prior active was archived
    assert statuses[a2['id']] == 'active'


def test_promote_integrity_error_surfaces_clean_conflict(client, db_session, monkeypatch):
    """Under Postgres a concurrent promote can race past the read-then-write and
    trip the `uq_model_artifacts_one_active_per_org` partial unique index. The
    repository must catch the resulting IntegrityError, roll back, and raise a
    clean `ActiveModelConflictError` instead of letting a raw 500 escape.

    SQLite doesn't apply the partial index, so we simulate the DB rejecting the
    commit by patching the session's `commit`.
    """
    import pytest
    from sqlalchemy.exc import IntegrityError

    from apps.backend.app.repositories.model_artifacts import (
        ActiveModelConflictError,
        ModelArtifactRepository,
    )

    _seed_labeled_corpus(client, db_session)
    art = client.post('/v1/admin/models/retrain', json={}, headers=ORG).json()['artifact']
    org_id = _org_id(db_session)

    repo = ModelArtifactRepository(db_session)
    rolled_back: list[bool] = []
    real_rollback = db_session.rollback

    def _boom():
        raise IntegrityError('insert', {}, Exception('uq_model_artifacts_one_active_per_org'))

    def _track_rollback():
        rolled_back.append(True)
        real_rollback()

    monkeypatch.setattr(db_session, 'commit', _boom)
    monkeypatch.setattr(db_session, 'rollback', _track_rollback)

    with pytest.raises(ActiveModelConflictError):
        repo.promote(org_id, art['id'])
    assert rolled_back == [True]


def test_promote_endpoint_returns_409_not_500_on_conflict(client, db_session, monkeypatch):
    """The promote endpoint must catch `ActiveModelConflictError` from the repo
    (a lost at-most-one-active race) and return a clean 409, not a 500. The
    repo-only test above proves `promote()` raises it; this proves the endpoint
    translates it instead of letting an unhandled exception 500. Mirrors the
    policy activate endpoint's `active_policy_conflict` handling.
    """
    from apps.backend.app.repositories.model_artifacts import (
        ActiveModelConflictError,
        ModelArtifactRepository,
    )

    _seed_labeled_corpus(client, db_session)
    art = client.post('/v1/admin/models/retrain', json={}, headers=ORG).json()['artifact']

    def _conflict(self, org_id, artifact_id):
        raise ActiveModelConflictError('lost the race')

    monkeypatch.setattr(ModelArtifactRepository, 'promote', _conflict)

    r = client.post(f'/v1/admin/models/{art["id"]}/promote', json={}, headers=ORG)
    assert r.status_code == 409
    assert r.json() == {'detail': 'active_model_conflict'}


def test_model_artifact_declares_partial_active_index():
    """The ORM declares the Postgres partial unique index mirroring policies."""
    from apps.backend.app.db.models import ModelArtifact

    idx = {i.name for i in ModelArtifact.__table__.indexes}
    assert 'uq_model_artifacts_one_active_per_org' in idx


def test_promote_quality_gate_rejects_unreliable_candidate(client, db_session):
    """A candidate with unreliable / sub-threshold metrics is rejected (422)
    unless the operator explicitly overrides the gate."""
    from apps.backend.app.repositories.model_artifacts import ModelArtifactRepository

    # Seed the org via enroll so it exists.
    _enroll(client, 'gate-host')
    org_id = _org_id(db_session)

    repo = ModelArtifactRepository(db_session)
    art = repo.create_candidate(
        org_id,
        content={'feature_names': retrain.FEATURE_NAMES, 'weights': [], 'bias': 0.0,
                 'feature_means': [], 'feature_stds': [], 'threshold': 0.5},
        sha256='c' * 64,
        metrics={'reliable': False, 'precision': 0.2, 'recall': 0.1, 'fpr': 0.5},
        n_samples=4, n_positive=2, n_negative=2,
    )

    r = client.post(f'/v1/admin/models/{art.id}/promote', json={}, headers=ORG)
    assert r.status_code == 422
    assert r.json()['detail']['error'] == 'quality_gate_failed'
    assert r.json()['detail']['reasons']  # non-empty

    # Override promotes it, and the audit records the override.
    r2 = client.post(
        f'/v1/admin/models/{art.id}/promote?override_quality_gate=true', json={}, headers=ORG
    )
    assert r2.status_code == 200 and r2.json()['status'] == 'active'
    audit = client.get('/v1/admin/audit?action=model.promote', headers=ORG).json()
    assert audit['total'] == 1
    assert audit['items'][0]['details']['quality_gate_overridden'] is True
