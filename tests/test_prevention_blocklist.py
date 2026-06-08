"""The agent's fanotify blocklist must draw exec-blocking hashes ONLY from the
IOC feed's operator-promoted `enforce` subset — never the full detection set.

This is the safety contract for ingesting external threat intel: an imported
feed lights up detection but cannot block execution until a human promotes an
indicator (which lands it in `enforce.sha256`).

These tests exercise the REAL `load_iocs` + `_prevention_blocklist` against a
real `iocs.json` written under a temp HOME — not a mocked loader. A mocked
loader hides the regression where `load_iocs` normalizes the cache and drops
the `enforce` key, leaving hash-based prevention permanently dead.
"""

from __future__ import annotations

import json
import os

from apps.agent.solen_agent.collect import ioc as ioc_mod
from apps.agent.solen_agent.runtime import loop


def _write_feed(home: str, feed: dict) -> None:
    solen = os.path.join(home, '.solen')
    os.makedirs(solen, exist_ok=True)
    with open(os.path.join(solen, 'iocs.json'), 'w', encoding='utf-8') as f:
        json.dump(feed, f)


def _blocklist(monkeypatch, tmp_path, feed: dict, cfg: dict | None = None):
    home = str(tmp_path)
    _write_feed(home, feed)
    monkeypatch.setenv('HOME', home)
    # solen_home() is read by load_iocs via os.path.expanduser('~').
    return loop._prevention_blocklist(cfg or {})


def test_enforce_hash_flows_through_real_loader(monkeypatch, tmp_path):
    # Regression: load_iocs must preserve enforce.sha256 so the promoted hash
    # actually reaches the prevention blocklist (it was being dropped).
    feed = {
        'sha256': ['a' * 64, 'b' * 64],     # full detection set
        'enforce': {'sha256': ['A' * 64]},   # only this one is promoted (cased)
    }
    _, hashes = _blocklist(monkeypatch, tmp_path, feed)
    # Promoted hash flows through, lower-cased; the detection-only 'b' does not.
    assert hashes == ['a' * 64]
    assert ('b' * 64) not in hashes


def test_detection_only_feed_blocks_nothing(monkeypatch, tmp_path):
    # A freshly-imported feed: detection hashes present, enforce subset empty.
    feed = {'sha256': ['a' * 64, 'b' * 64], 'enforce': {'sha256': []}}
    _, hashes = _blocklist(monkeypatch, tmp_path, feed)
    assert hashes == []


def test_legacy_feed_without_enforce_section_blocks_nothing(monkeypatch, tmp_path):
    # Backward compat / safe default: no enforce section -> no hash blocking.
    feed = {'sha256': ['a' * 64], 'meta': {}}
    _, hashes = _blocklist(monkeypatch, tmp_path, feed)
    assert hashes == []


def test_malformed_enforce_section_blocks_nothing(monkeypatch, tmp_path):
    # enforce present but malformed -> empty, never an exception.
    feed = {'sha256': ['a' * 64], 'enforce': 'not-a-dict'}
    _, hashes = _blocklist(monkeypatch, tmp_path, feed)
    assert hashes == []


def test_config_paths_still_apply(monkeypatch, tmp_path):
    feed = {'enforce': {'sha256': []}}
    paths, hashes = _blocklist(
        monkeypatch, tmp_path, feed, {'prevention_paths': '/tmp/,/dev/shm/'}
    )
    assert paths == ['/tmp/', '/dev/shm/']
    assert hashes == []


def test_missing_iocs_is_safe(monkeypatch, tmp_path):
    # No iocs.json at all -> load_iocs returns {} -> empty blocklist.
    home = str(tmp_path)
    os.makedirs(os.path.join(home, '.solen'), exist_ok=True)
    monkeypatch.setenv('HOME', home)
    assert loop.load_iocs() == {}
    _, hashes = loop._prevention_blocklist({})
    assert hashes == []


def test_load_iocs_preserves_enforce_directly(tmp_path):
    # Direct unit check on the loader: the enforce subset survives normalization.
    p = os.path.join(str(tmp_path), 'iocs.json')
    with open(p, 'w', encoding='utf-8') as f:
        json.dump({'sha256': ['a' * 64], 'enforce': {'sha256': ['A' * 64]}}, f)
    iocs = ioc_mod.load_iocs(p)
    assert iocs['enforce']['sha256'] == {'a' * 64}
