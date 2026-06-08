"""Tests for the cross-platform persistence-mechanism enumerator."""

from __future__ import annotations

from unittest.mock import patch

from apps.agent.solen_agent.collect import persistence


def test_count_files_in_skips_dotfiles_and_dirs(tmp_path):
    d = tmp_path / 'agents'
    d.mkdir()
    (d / 'plain1.plist').write_text('a')
    (d / 'plain2.plist').write_text('b')
    (d / '.DS_Store').write_text('macos')
    (d / 'subdir').mkdir()  # not a persistence file
    assert persistence._count_files_in([str(d)]) == 2


def test_count_files_in_handles_missing_dir():
    assert persistence._count_files_in(['/this/does/not/exist']) == 0


def _patch_home(monkeypatch, home_dir):
    """Force `persistence._expanduser_safe` to resolve `~` against
    `home_dir` regardless of what other tests' global patches did to
    `os.path.expanduser`."""
    home_str = str(home_dir)

    def fake_expand(p):
        return p.replace('~', home_str, 1) if p.startswith('~') else p

    monkeypatch.setattr(persistence, '_expanduser_safe', fake_expand)


def test_macos_persistence_uses_canonical_dirs(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    (home / 'Library' / 'LaunchAgents').mkdir(parents=True)
    (home / 'Library' / 'LaunchAgents' / 'a.plist').write_text('x')
    (home / 'Library' / 'LaunchDaemons').mkdir(parents=True)
    (home / 'Library' / 'LaunchDaemons' / 'b.plist').write_text('y')
    _patch_home(monkeypatch, home)
    assert persistence._count_macos_persistence() >= 2


def test_linux_persistence_includes_autostart_and_systemd_user(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    (home / '.config' / 'autostart').mkdir(parents=True)
    (home / '.config' / 'autostart' / 'a.desktop').write_text('x')
    (home / '.config' / 'systemd' / 'user').mkdir(parents=True)
    (home / '.config' / 'systemd' / 'user' / 'b.service').write_text('y')
    _patch_home(monkeypatch, home)
    assert persistence._count_linux_persistence() == 2


def test_linux_persistence_includes_user_crontab_file(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    home.mkdir()
    (home / '.crontab').write_text('* * * * * echo')
    _patch_home(monkeypatch, home)
    assert persistence._count_linux_persistence() == 1


def test_windows_persistence_returns_0_when_winreg_missing():
    """On non-Windows hosts winreg isn't importable; the function must
    not raise."""
    with patch.dict('sys.modules', {'winreg': None}):
        assert persistence._count_windows_persistence() == 0


def test_count_persistence_entries_dispatches_on_os(monkeypatch, tmp_path):
    home = tmp_path / 'home'
    (home / '.config' / 'autostart').mkdir(parents=True)
    (home / '.config' / 'autostart' / 'a.desktop').write_text('x')
    _patch_home(monkeypatch, home)
    monkeypatch.setattr(persistence.platform, 'system', lambda: 'Linux')
    assert persistence.count_persistence_entries() == 1


def test_count_persistence_swallows_exceptions(monkeypatch):
    monkeypatch.setattr(persistence.platform, 'system', lambda: 'Linux')
    monkeypatch.setattr(persistence, '_count_linux_persistence', lambda: 1 / 0)
    assert persistence.count_persistence_entries() == 0
