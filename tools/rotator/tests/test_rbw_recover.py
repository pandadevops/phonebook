"""rbw_recover tests — PAN-1120. subprocess + platform mocked."""
from __future__ import annotations

import platform
from unittest import mock

from secret_rotator import rbw_recover


def test_dry_run_executes_nothing():
    runner = mock.MagicMock()
    res = rbw_recover.recover_rbw(dry_run=True, runner=runner)
    runner.assert_not_called()
    assert res["login_required"] is True
    assert all(status == "skipped" for _, status in res["steps"])


def test_runs_stop_purge_then_keychain_on_mac():
    runner = mock.MagicMock(return_value=mock.MagicMock(returncode=0))
    with mock.patch.object(platform, "system", return_value="Darwin"):
        res = rbw_recover.recover_rbw(runner=runner)
    cmds = [cmd for cmd, _ in res["steps"]]
    assert cmds[0] == ["rbw", "stop-agent"]
    assert cmds[1] == ["rbw", "purge"]
    assert ["security", "delete-generic-password", "-s", "pinentry-mac"] in cmds
    # login is interactive — must NEVER be auto-run
    assert not any(c[:2] == ["rbw", "login"] for c in cmds)
    assert res["login_required"] is True


def test_skips_keychain_off_mac():
    runner = mock.MagicMock(return_value=mock.MagicMock(returncode=0))
    with mock.patch.object(platform, "system", return_value="Linux"):
        res = rbw_recover.recover_rbw(runner=runner)
    cmds = [cmd for cmd, _ in res["steps"]]
    assert ["security", "delete-generic-password", "-s", "pinentry-mac"] not in cmds
    assert cmds == [["rbw", "stop-agent"], ["rbw", "purge"]]


def test_tolerates_nonzero_rc():
    # keychain entry absent (security rc=44) / agent already down — still completes
    runner = mock.MagicMock(return_value=mock.MagicMock(returncode=44))
    res = rbw_recover.recover_rbw(runner=runner)
    assert res["login_required"] is True
    assert "rbw login" in res["next_steps"]
