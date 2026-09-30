"""nut_cred consumer tests (PAN-693).

Covers the two NUT file shapes the rotator must rewrite:
  - /etc/nut/upsd.users  — INI [user] block, `password = <val>` (+ instcmds/actions/upsmon role)
  - /etc/nut/upsmon.conf — positional `MONITOR ups@host N user <PASS> role` (field 5)

Pure rewrite functions are unit-tested directly. apply() orchestration
(ssh + sudo + ordered reload) is tested with subprocess.run mocked.
"""
from __future__ import annotations

from unittest.mock import MagicMock, call, patch

import pytest

from secret_rotator.consumers.nut_cred import (
    NutCredConsumer,
    rewrite_upsd_users,
    rewrite_upsmon_conf,
    validate_nut_password,
)
from secret_rotator.schema import Consumer


# ----------------------------- validate -----------------------------

@pytest.mark.parametrize("bad", ["", "has space", "tab\tted", "hash#bad", " ", "a b"])
def test_validate_rejects_unsafe_passwords(bad):
    with pytest.raises(ValueError):
        validate_nut_password(bad)


def test_validate_accepts_safe_password():
    validate_nut_password("Abc123_-xyz")  # no raise


# --------------------------- upsd.users ------------------------------

UPSD_USERS = """\
[admin]
    password = OLDADMIN
    instcmds = ALL
    actions = SET

[upsmon-primary]
    password = OLDMON
    upsmon primary
"""


def test_upsd_users_rewrites_only_target_section_password():
    out = rewrite_upsd_users(UPSD_USERS, user="upsmon-primary", password="NEWMON")
    assert "password = NEWMON" in out
    assert "password = OLDADMIN" in out          # other section untouched
    assert "OLDMON" not in out
    assert out.count("password = NEWMON") == 1


def test_upsd_users_preserves_admin_instcmds_actions():
    out = rewrite_upsd_users(UPSD_USERS, user="admin", password="NEWADMIN",
                             instcmds="ALL", actions="SET")
    assert "[admin]" in out and "password = NEWADMIN" in out
    assert "instcmds = ALL" in out
    assert "actions = SET" in out
    # upsmon section fully preserved
    assert "[upsmon-primary]" in out and "password = OLDMON" in out


def test_upsd_users_idempotent():
    once = rewrite_upsd_users(UPSD_USERS, user="upsmon-primary", password="NEWMON")
    twice = rewrite_upsd_users(once, user="upsmon-primary", password="NEWMON")
    assert once == twice


def test_upsd_users_appends_missing_section():
    out = rewrite_upsd_users(UPSD_USERS, user="nut-admin", password="ADMINPW",
                             instcmds="ALL", actions="SET")
    assert "[nut-admin]" in out
    assert "password = ADMINPW" in out
    assert "instcmds = ALL" in out
    # original sections still intact
    assert "[admin]" in out and "[upsmon-primary]" in out


def test_upsd_users_writes_upsmon_role():
    out = rewrite_upsd_users("[upsmon-primary]\n    password = X\n",
                             user="upsmon-primary", password="Y",
                             upsmon_role="primary")
    assert "upsmon primary" in out
    assert "password = Y" in out


# --------------------------- upsmon.conf -----------------------------

UPSMON_CONF = """\
# upsmon configuration
RUN_AS_USER nut

MONITOR cyberpower@localhost 1 upsmon-primary OLDPASS primary
MONITOR cyberpower@192.168.0.241 1 upsmon-secondary OTHERPASS secondary

MINSUPPLIES 1
"""


def test_upsmon_conf_rewrites_only_matching_monitor_line():
    out = rewrite_upsmon_conf(UPSMON_CONF, ups="cyberpower@localhost",
                              user="upsmon-primary", new_password="NEWPASS")
    assert "MONITOR cyberpower@localhost 1 upsmon-primary NEWPASS primary" in out
    assert "OLDPASS" not in out


def test_upsmon_conf_preserves_other_monitor_lines():
    out = rewrite_upsmon_conf(UPSMON_CONF, ups="cyberpower@localhost",
                              user="upsmon-primary", new_password="NEWPASS")
    # the non-matching MONITOR line is byte-identical
    assert "MONITOR cyberpower@192.168.0.241 1 upsmon-secondary OTHERPASS secondary" in out
    # non-MONITOR content preserved
    assert "RUN_AS_USER nut" in out
    assert "MINSUPPLIES 1" in out
    assert out.count("MONITOR ") == 2


def test_upsmon_conf_rejects_value_with_whitespace():
    with pytest.raises(ValueError):
        rewrite_upsmon_conf(UPSMON_CONF, ups="cyberpower@localhost",
                            user="upsmon-primary", new_password="bad pass")


def test_upsmon_conf_no_match_is_error():
    with pytest.raises(ValueError):
        rewrite_upsmon_conf(UPSMON_CONF, ups="nope@nowhere",
                            user="ghost", new_password="X")


def test_upsmon_conf_idempotent():
    once = rewrite_upsmon_conf(UPSMON_CONF, ups="cyberpower@localhost",
                               user="upsmon-primary", new_password="NEWPASS")
    twice = rewrite_upsmon_conf(once, ups="cyberpower@localhost",
                                user="upsmon-primary", new_password="NEWPASS")
    assert once == twice


# ----------------------------- apply() -------------------------------

def _consumer(**kw) -> Consumer:
    base = dict(
        kind="nut_cred",
        host="d8vee@192.168.0.241",
        ssh_key="~/.ssh/n8n_pi",
        nut_user="upsmon-primary",
        upsd_users_path="/etc/nut/upsd.users",
        upsmon_conf_path="/etc/nut/upsmon.conf",
        upsmon_ups="cyberpower@localhost",
        upsd_upsmon_role="primary",
    )
    base.update(kw)
    return Consumer(**base)


def test_apply_dry_run_skips_subprocess():
    with patch("secret_rotator.consumers.nut_cred.subprocess.run") as m:
        status, label = NutCredConsumer().apply(_consumer(), "NEWPASS", dry_run=True)
    assert status == "skipped"
    assert "192.168.0.241" in label
    m.assert_not_called()


def test_apply_rejects_unsafe_value():
    with pytest.raises(ValueError):
        NutCredConsumer().apply(_consumer(), "bad pass")


def test_apply_password_via_stdin_never_in_argv():
    with patch("secret_rotator.consumers.nut_cred.subprocess.run") as m:
        m.return_value = MagicMock(returncode=0, stdout="ok\n", stderr="")
        status, _ = NutCredConsumer().apply(_consumer(), "SUPERSECRET")
    assert status == "ok"
    write_call = m.call_args_list[0]
    assert write_call.kwargs["input"] == "SUPERSECRET"
    for c in m.call_args_list:
        assert "SUPERSECRET" not in " ".join(c.args[0])


def test_apply_reload_sequence_is_server_then_monitor_no_gap():
    with patch("secret_rotator.consumers.nut_cred.subprocess.run") as m:
        m.return_value = MagicMock(returncode=0, stdout="ok\n", stderr="")
        NutCredConsumer().apply(_consumer(), "NEWPASS")
    # exactly 3 ssh invocations: write shim, reload server, reload monitor
    assert len(m.call_args_list) == 3
    joined = [" ".join(c.args[0]) for c in m.call_args_list]
    assert "upsd.users" in joined[0] or "upsmon.conf" in joined[0]
    srv_idx = next(i for i, s in enumerate(joined) if "nut-server" in s and "reload" in s)
    mon_idx = next(i for i, s in enumerate(joined) if "nut-monitor" in s and "reload" in s)
    assert srv_idx == 1 and mon_idx == 2  # server immediately before monitor


def test_apply_aborts_monitor_reload_if_server_reload_fails():
    rc = [MagicMock(returncode=0, stdout="ok\n", stderr=""),   # write
          MagicMock(returncode=1, stdout="", stderr="reload fail")]  # server reload
    with patch("secret_rotator.consumers.nut_cred.subprocess.run", side_effect=rc) as m:
        with pytest.raises(RuntimeError):
            NutCredConsumer().apply(_consumer(), "NEWPASS")
    assert len(m.call_args_list) == 2  # monitor reload never attempted


def test_apply_passes_pass_file_param_when_set():
    """nut-admin needs the raw value mirrored to /etc/nut/nut-admin-pass.
    The shim must receive the pass-file path as a param (non-secret)."""
    c = _consumer(nut_user="nut-admin", upsd_users_path="/etc/nut/upsd.users",
                  upsmon_conf_path=None, upsmon_ups=None, upsd_upsmon_role=None,
                  upsd_instcmds="ALL", upsd_actions="SET",
                  nut_pass_file="/etc/nut/nut-admin-pass")
    with patch("secret_rotator.consumers.nut_cred.subprocess.run") as m:
        m.return_value = MagicMock(returncode=0, stdout="ok\n", stderr="")
        status, _ = NutCredConsumer().apply(c, "ADMINPW")
    assert status == "ok"
    write_argv = " ".join(m.call_args_list[0].args[0])
    assert "/etc/nut/nut-admin-pass" in write_argv
    assert "ADMINPW" not in write_argv  # value only via stdin


def test_get_consumer_resolves_nut_cred():
    from secret_rotator.consumers import get_consumer
    assert isinstance(get_consumer("nut_cred"), NutCredConsumer)
