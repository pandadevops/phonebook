"""macOS Keychain consumer tests — mock subprocess.run, no real keychain writes."""
from __future__ import annotations

import subprocess
from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.consumers.keychain import KeychainConsumer
from secret_rotator.schema import Consumer


def _ok_result():
    r = MagicMock(spec=subprocess.CompletedProcess)
    r.returncode = 0
    r.stdout = ""
    r.stderr = ""
    return r


def _consumer(**kw):
    base = dict(
        kind="keychain",
        keychain_service="gitlab.pandaops.dev",
        keychain_account="d8vee",
    )
    base.update(kw)
    return Consumer(**base)


def _delete_notfound():
    r = MagicMock(spec=subprocess.CompletedProcess)
    r.returncode = 44  # not found — benign
    r.stdout = ""
    r.stderr = "security: SecKeychainSearchCopyNext: The specified item could not be found"
    return r


@patch("platform.system", return_value="Darwin")
def test_apply_internet_password_default(_p):
    c = _consumer()
    with patch("subprocess.run", side_effect=[_delete_notfound(), _ok_result()]) as run:
        s, label = KeychainConsumer().apply(c, "glpat-newvalue")
    assert s == "ok"
    assert "internet" in label
    assert "gitlab.pandaops.dev" in label
    # First call = delete, second = add.
    assert run.call_args_list[0][0][0][1] == "delete-internet-password"
    add_argv = run.call_args_list[1][0][0]
    assert add_argv[1] == "add-internet-password"
    assert "-U" not in add_argv  # no longer using -U flag
    assert "-s" in add_argv and "gitlab.pandaops.dev" in add_argv
    assert "-a" in add_argv and "d8vee" in add_argv
    assert "-w" in add_argv and "glpat-newvalue" in add_argv


@patch("platform.system", return_value="Darwin")
def test_apply_when_no_existing_item(_p):
    """Delete returns rc=44 (not found) — treat as benign, proceed to add."""
    c = _consumer()
    with patch("subprocess.run", side_effect=[_delete_notfound(), _ok_result()]) as run:
        s, _ = KeychainConsumer().apply(c, "x")
    assert s == "ok"
    assert run.call_count == 2


@patch("platform.system", return_value="Darwin")
def test_apply_when_existing_item(_p):
    """Delete returns rc=0 (found+removed) — proceed to add fresh."""
    c = _consumer()
    with patch("subprocess.run", side_effect=[_ok_result(), _ok_result()]) as run:
        s, _ = KeychainConsumer().apply(c, "x")
    assert s == "ok"
    assert run.call_count == 2


@patch("platform.system", return_value="Darwin")
def test_apply_fails_when_delete_unexpected_error(_p):
    bad_delete = MagicMock(spec=subprocess.CompletedProcess)
    bad_delete.returncode = 51  # arbitrary non-44 non-0 error
    bad_delete.stderr = "security: unexpected"
    with patch("subprocess.run", return_value=bad_delete):
        with pytest.raises(RuntimeError, match="delete-internet-password failed"):
            KeychainConsumer().apply(_consumer(), "x")


@patch("platform.system", return_value="Darwin")
def test_apply_generic_password(_p):
    c = _consumer(keychain_kind="generic")
    with patch("subprocess.run", side_effect=[_delete_notfound(), _ok_result()]) as run:
        s, _ = KeychainConsumer().apply(c, "x")
    assert s == "ok"
    assert run.call_args_list[0][0][0][1] == "delete-generic-password"
    assert run.call_args_list[1][0][0][1] == "add-generic-password"


@patch("platform.system", return_value="Darwin")
def test_apply_with_label(_p):
    c = _consumer(keychain_label="GitLab CE PAT")
    with patch("subprocess.run", side_effect=[_delete_notfound(), _ok_result()]) as run:
        KeychainConsumer().apply(c, "x")
    add_argv = run.call_args_list[1][0][0]
    assert "-l" in add_argv
    assert "GitLab CE PAT" in add_argv


@patch("platform.system", return_value="Darwin")
def test_apply_dry_run(_p):
    with patch("subprocess.run") as run:
        s, label = KeychainConsumer().apply(_consumer(), "x", dry_run=True)
    assert s == "skipped"
    run.assert_not_called()
    assert "gitlab.pandaops.dev" in label


@patch("platform.system", return_value="Darwin")
def test_apply_fails_on_security_nonzero(_p):
    bad = MagicMock(spec=subprocess.CompletedProcess)
    bad.returncode = 1
    bad.stderr = "security: SecKeychainAddInternetPassword: Some error"
    # Delete succeeds, add fails.
    with patch("subprocess.run", side_effect=[_delete_notfound(), bad]):
        with pytest.raises(RuntimeError, match="security add-internet-password failed"):
            KeychainConsumer().apply(_consumer(), "x")


def test_apply_rejects_missing_fields():
    with pytest.raises(ValueError, match="keychain_service"):
        KeychainConsumer().apply(Consumer(kind="keychain"), "x")


@patch("platform.system", return_value="Darwin")
def test_apply_rejects_empty_value(_p):
    with pytest.raises(ValueError, match="empty"):
        KeychainConsumer().apply(_consumer(), "")


@patch("platform.system", return_value="Linux")
def test_apply_rejects_non_darwin(_p):
    with pytest.raises(RuntimeError, match="Mac-only"):
        KeychainConsumer().apply(_consumer(), "x")


@patch("platform.system", return_value="Darwin")
def test_apply_rejects_invalid_kind(_p):
    c = _consumer(keychain_kind="bogus")
    with pytest.raises(ValueError, match="must be 'internet' or 'generic'"):
        KeychainConsumer().apply(c, "x")


def test_get_consumer_resolves():
    from secret_rotator.consumers import get_consumer
    assert isinstance(get_consumer("keychain"), KeychainConsumer)


@patch("platform.system", return_value="Darwin")
def test_read_current_returns_value(_p):
    found = MagicMock(spec=subprocess.CompletedProcess)
    found.returncode = 0
    found.stdout = "glpat-currentvalue\n"
    found.stderr = ""
    with patch("subprocess.run", return_value=found) as run:
        out = KeychainConsumer().read_current(_consumer())
    assert out == "glpat-currentvalue"
    argv = run.call_args[0][0]
    assert argv[1] == "find-internet-password"
    assert "-w" in argv


@patch("platform.system", return_value="Darwin")
def test_read_current_returns_none_when_absent(_p):
    notfound = MagicMock(spec=subprocess.CompletedProcess)
    notfound.returncode = 44
    notfound.stdout = ""
    notfound.stderr = "not found"
    with patch("subprocess.run", return_value=notfound):
        assert KeychainConsumer().read_current(_consumer()) is None


@patch("platform.system", return_value="Linux")
def test_read_current_returns_none_on_non_darwin(_p):
    assert KeychainConsumer().read_current(_consumer()) is None


def test_read_current_returns_none_on_missing_fields():
    assert KeychainConsumer().read_current(Consumer(kind="keychain")) is None
