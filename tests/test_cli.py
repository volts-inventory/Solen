"""CLI argument-precedence tests.

Finding 1: an unset `--interval` must fall through to the config /
SOLEN_INTERVAL value instead of always being shadowed by the argparse
default. An explicit `--interval` still overrides config.
"""

from __future__ import annotations

import unittest
from unittest.mock import patch

from apps.agent.solen_agent import cli


class TestCliIntervalPrecedence(unittest.TestCase):
    def _run_main_capturing_interval(self, argv, cfg):
        captured = {}

        def _fake_run_loop(interval, no_update, c):
            captured['interval'] = interval

        with (
            patch.object(cli, 'load_config', return_value=cfg),
            patch.object(cli, 'run_loop', side_effect=_fake_run_loop),
        ):
            rc = cli.main(argv)
        self.assertEqual(rc, 0)
        return captured['interval']

    def test_config_interval_honored_when_flag_absent(self):
        # No --interval passed: the config value must win (previously the
        # argparse default=600 always shadowed it).
        interval = self._run_main_capturing_interval([], {'interval': 123})
        self.assertEqual(interval, 123)

    def test_explicit_flag_overrides_config(self):
        interval = self._run_main_capturing_interval(
            ['--interval', '45'], {'interval': 123}
        )
        self.assertEqual(interval, 45)

    def test_final_default_when_neither_set(self):
        # Empty config + no flag => the sane final default.
        interval = self._run_main_capturing_interval([], {})
        self.assertEqual(interval, 600)


if __name__ == '__main__':
    unittest.main()
