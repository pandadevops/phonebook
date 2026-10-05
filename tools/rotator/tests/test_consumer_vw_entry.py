"""vw_entry consumer tests (PAN-480)."""
from __future__ import annotations

import subprocess
from unittest.mock import patch

from secret_rotator.consumers.vw_entry import VwEntryConsumer
from secret_rotator.schema import Consumer


def test_requires_item_name():
    c = Consumer(kind="vw_entry")
    s, msg = VwEntryConsumer().apply(c, "v")
    assert s == "fail"
    assert "vw_item_name" in msg


def test_dry_run_no_exec():
    c = Consumer(kind="vw_entry", vw_item_name="My Item")
    s, label = VwEntryConsumer().apply(c, "v", dry_run=True)
    assert s == "skipped"
    assert "vw://My Item#password" in label


def test_unsupported_field_rejected():
    c = Consumer(kind="vw_entry", vw_item_name="x", vw_field="custom_thing")
    s, msg = VwEntryConsumer().apply(c, "v")
    assert s == "fail"
    assert "not supported" in msg


def test_no_binary_returns_fail(monkeypatch):
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    c = Consumer(kind="vw_entry", vw_item_name="x")
    with patch("shutil.which", return_value=None):
        s, msg = VwEntryConsumer().apply(c, "v")
    assert s == "fail"
    assert "neither rbw nor bw" in msg


def test_ok_when_rbw_succeeds(monkeypatch):
    # First-mint path: list (absent) + add + readback.
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    c = Consumer(kind="vw_entry", vw_item_name="My Item")
    list_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="Other\n", stderr="")
    add_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    readback = subprocess.CompletedProcess(args=[], returncode=0, stdout="newval\n", stderr="")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", side_effect=[list_result, add_result, readback]) as mrun:
        s, label = VwEntryConsumer().apply(c, "newval")
    assert s == "ok"
    assert "vw://My Item#password" == label
    # confirm add call carried stdin payload + EDITOR override
    add_call = mrun.call_args_list[1]
    assert add_call.kwargs["input"] == "newval\n"
    assert add_call.kwargs["env"]["EDITOR"] == "cp /dev/stdin"


def test_fail_when_rbw_nonzero(monkeypatch):
    # Failure injected at add step (after list says absent).
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    c = Consumer(kind="vw_entry", vw_item_name="x")
    list_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    add_fail = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="boom")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", side_effect=[list_result, add_fail]):
        s, msg = VwEntryConsumer().apply(c, "v")
    assert s == "fail"
    assert "exit 1" in msg
    assert "boom" in msg


def test_get_consumer_resolves_vw_entry():
    from secret_rotator.consumers import get_consumer
    assert isinstance(get_consumer("vw_entry"), VwEntryConsumer)


def test_existing_entry_uses_remove_add_readback(monkeypatch):
    """When vw item already exists, consumer must use rbw remove + rbw add + readback.

    Replaces the old `rbw edit` flow (silent no-op per feedback_rbw_edit_silent_noop).
    """
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    c = Consumer(kind="vw_entry", vw_item_name="Existing Item")
    list_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="Other\nExisting Item\nAnother\n", stderr="")
    username_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="registry-user\n", stderr="")
    old_value_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="oldval\n", stderr="")
    rm_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    add_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    readback = subprocess.CompletedProcess(args=[], returncode=0, stdout="newval\n", stderr="")
    with patch("shutil.which", return_value="rbw"), \
         patch(
             "subprocess.run",
             side_effect=[
                 list_result,
                 username_result,
                 old_value_result,
                 rm_result,
                 add_result,
                 readback,
             ],
         ) as mrun:
        s, label = VwEntryConsumer().apply(c, "newval")
    assert s == "ok"
    assert label == "vw://Existing Item#password"
    # call order: list, read username, read old password, remove, add, get.
    assert mrun.call_args_list[1].args[0] == [
        "rbw", "get", "--field", "username", "Existing Item"
    ]
    assert mrun.call_args_list[2].args[0] == ["rbw", "get", "Existing Item"]
    assert mrun.call_args_list[3].args[0] == ["rbw", "remove", "Existing Item"]
    assert mrun.call_args_list[4].args[0] == [
        "rbw", "add", "Existing Item", "registry-user"
    ]
    assert mrun.call_args_list[5].args[0] == ["rbw", "get", "Existing Item"]


def test_missing_entry_uses_add_verb(monkeypatch):
    """First-mint path: list (absent) → add → readback. No remove."""
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    c = Consumer(kind="vw_entry", vw_item_name="brand-new-pass")
    list_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="Other\nUnrelated\n", stderr="")
    add_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    readback = subprocess.CompletedProcess(args=[], returncode=0, stdout="newval\n", stderr="")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", side_effect=[list_result, add_result, readback]) as mrun:
        s, label = VwEntryConsumer().apply(c, "newval")
    assert s == "ok"
    assert label == "vw://brand-new-pass#password"
    add_call = mrun.call_args_list[1]
    assert add_call.args[0] == ["rbw", "add", "brand-new-pass"]
    assert add_call.kwargs["input"] == "newval\n"


def test_existence_probe_substring_match_rejected(monkeypatch):
    """`rbw list` output containing the item as a substring (not exact line) must NOT be treated as existing."""
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    c = Consumer(kind="vw_entry", vw_item_name="nut")  # would substring-match 'nut-admin'
    list_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="nut-admin\nnut-upsmon-primary\n", stderr="")
    add_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    readback = subprocess.CompletedProcess(args=[], returncode=0, stdout="v\n", stderr="")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", side_effect=[list_result, add_result, readback]) as mrun:
        s, _ = VwEntryConsumer().apply(c, "v")
    assert s == "ok"
    # second call is `add` directly (no remove), proving exact-line discrimination
    assert mrun.call_args_list[1].args[0] == ["rbw", "add", "nut"]


def test_readback_mismatch_returns_fail(monkeypatch):
    """If `rbw get` returns a value other than what we wrote, surface as fail."""
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    c = Consumer(kind="vw_entry", vw_item_name="My Item")
    list_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    add_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    readback = subprocess.CompletedProcess(args=[], returncode=0, stdout="STALE\n", stderr="")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", side_effect=[list_result, add_result, readback]):
        s, msg = VwEntryConsumer().apply(c, "newval")
    assert s == "fail"
    assert "readback mismatch" in msg


def test_existing_entry_remove_failure_aborts_before_add(monkeypatch):
    """If remove fails on an existing entry, do NOT proceed to add (would orphan original)."""
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    c = Consumer(kind="vw_entry", vw_item_name="Existing")
    list_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="Existing\n", stderr="")
    username_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="user\n", stderr="")
    old_value_result = subprocess.CompletedProcess(args=[], returncode=0, stdout="old\n", stderr="")
    rm_fail = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="busy")
    with patch("shutil.which", return_value="rbw"), \
         patch(
             "subprocess.run",
             side_effect=[list_result, username_result, old_value_result, rm_fail],
         ) as mrun:
        s, msg = VwEntryConsumer().apply(c, "v")
    assert s == "fail"
    assert "remove exit 1" in msg
    # list + metadata reads + remove. No add attempted.
    assert len(mrun.call_args_list) == 4


def test_existing_entry_add_failure_restores_password_and_username(monkeypatch):
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    c = Consumer(kind="vw_entry", vw_item_name="Existing")
    results = [
        subprocess.CompletedProcess(args=[], returncode=0, stdout="Existing\n", stderr=""),
        subprocess.CompletedProcess(args=[], returncode=0, stdout="registry-user\n", stderr=""),
        subprocess.CompletedProcess(args=[], returncode=0, stdout="old-value\n", stderr=""),
        subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
        subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="write failed"),
        subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr=""),
    ]
    with patch("shutil.which", return_value="rbw"), patch(
        "subprocess.run", side_effect=results
    ) as run:
        status, message = VwEntryConsumer().apply(c, "new-value")

    assert status == "fail"
    assert "original restored" in message
    restore = run.call_args_list[-1]
    assert restore.args[0] == ["rbw", "add", "Existing", "registry-user"]
    assert restore.kwargs["input"] == "old-value\n"
