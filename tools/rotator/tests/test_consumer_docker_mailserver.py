from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.consumers import get_consumer
from secret_rotator.consumers import docker_mailserver_relay as relay_mod
from secret_rotator.consumers.docker_mailserver_relay import REMOTE_SHIM
from secret_rotator.schema import Consumer

# A distinctive stand-in credential. It must never appear in argv, target
# labels, or logged metadata — only ever on the stdin pipe.
SECRET = "rotator-test-secret-1234"
VAULT_ITEM = "oci-email-delivery-agency-smtp"
VAULT_USERNAME = "smtp.auth@example.test"


def test_schema_and_registry_accept_consumer_kinds():
    assert get_consumer("docker_mailserver_account").__class__.__name__ == "DockerMailserverAccountConsumer"
    assert get_consumer("docker_mailserver_relay").__class__.__name__ == "DockerMailserverRelayConsumer"


def test_account_update_sends_secret_only_on_stdin():
    c = Consumer(kind="docker_mailserver_account", host="ubuntu@example", docker_container="incoming-mail",
                 mailbox="admin@example.test")
    with patch("secret_rotator.consumers.docker_mailserver_account.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        status, target = get_consumer(c.kind).apply(c, SECRET)
    assert status == "ok"
    args, kwargs = run.call_args
    assert kwargs["input"] == SECRET + "\n"
    assert SECRET not in " ".join(args[0])
    assert "setup email update admin@example.test" in args[0][-1]
    assert SECRET not in target
    # Live topology: ubuntu lacks docker.sock; `sudo -n docker` is required.
    assert args[0][-1].startswith("sudo -n docker exec -i")


def test_account_dms_sudo_false_drops_sudo_prefix():
    c = Consumer(kind="docker_mailserver_account", host="ubuntu@example", docker_container="incoming-mail",
                 mailbox="admin@example.test", dms_sudo=False)
    with patch("secret_rotator.consumers.docker_mailserver_account.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout="", stderr="")
        get_consumer(c.kind).apply(c, SECRET)
    remote_cmd = run.call_args.args[0][-1]
    assert remote_cmd.startswith("docker exec -i")
    assert "sudo" not in remote_cmd


def test_account_dry_run_and_fail_closed():
    c = Consumer(kind="docker_mailserver_account", host="h", docker_container="incoming-mail", mailbox="a@b")
    with patch("secret_rotator.consumers.docker_mailserver_account.subprocess.run") as run:
        status, _ = get_consumer(c.kind).apply(c, "x", dry_run=True)
        assert status == "skipped"
        run.assert_not_called()
        run.return_value = MagicMock(returncode=1, stdout="", stderr="failed")
        with pytest.raises(RuntimeError, match="account update failed"):
            get_consumer(c.kind).apply(c, "x")


def _relay_consumer(vw_item: bool = False) -> Consumer:
    if vw_item:
        return Consumer(kind="docker_mailserver_relay", host="ubuntu@example", docker_container="incoming-mail",
                        relay_path="/tmp/docker-mailserver/postfix-sasl-password.cf",
                        relay_domain="agency.pandaops.studio", relay_vw_item_name=VAULT_ITEM)
    return Consumer(kind="docker_mailserver_relay", host="ubuntu@example", docker_container="incoming-mail",
                    relay_path="/tmp/docker-mailserver/postfix-sasl-password.cf",
                    relay_domain="smtp.example.test", relay_username="relay@example.test")


def test_relay_write_uses_stdin_and_reloads_postfix():
    c = _relay_consumer()
    with patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout="updated\n", stderr="")
        status, target = get_consumer(c.kind).apply(c, SECRET)
    assert status == "ok"
    probe_call, write_call, reload_call = run.call_args_list
    assert "test -f /tmp/docker-mailserver/postfix-sasl-password.cf" in probe_call.args[0][-1]
    assert write_call.kwargs["input"] == SECRET
    assert SECRET not in " ".join(write_call.args[0])
    assert "postfix-sasl-password.cf" in " ".join(write_call.args[0])
    assert "postfix reload" in reload_call.args[0][-1]
    assert SECRET not in target
    # Live topology: both docker exec calls need `sudo -n` (no docker.sock).
    assert write_call.args[0][-1].startswith("sudo -n docker exec -i")
    assert reload_call.args[0][-1].startswith("sudo -n docker exec")


def test_relay_probe_missing_in_container_fails_closed():
    c = _relay_consumer()
    with patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run") as run:
        # probe (rc=1: file absent) then nothing else must run.
        run.return_value = MagicMock(returncode=1, stdout="", stderr="test: file not found")
        with pytest.raises(RuntimeError, match="not .*found inside container"):
            get_consumer(c.kind).apply(c, SECRET)
    run.assert_called_once()
    # No write, no reload, and no secret on the wire.
    assert run.call_args.kwargs.get("input") is None


def test_relay_dms_sudo_false_drops_sudo_prefix():
    c = _relay_consumer()
    c.dms_sudo = False
    with patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout="updated\n", stderr="")
        get_consumer(c.kind).apply(c, SECRET)
    probe_cmd, write_cmd, reload_cmd = (call.args[0][-1] for call in run.call_args_list)
    assert probe_cmd.startswith("docker exec ")
    assert write_cmd.startswith("docker exec -i")
    assert reload_cmd.startswith("docker exec")
    assert "sudo" not in probe_cmd and "sudo" not in write_cmd and "sudo" not in reload_cmd


def test_relay_write_failure_does_not_reload():
    c = _relay_consumer()
    with patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run") as run:
        # probe ok, write fails — reload must never run.
        run.side_effect = [MagicMock(returncode=0, stdout="", stderr=""),
                           MagicMock(returncode=1, stdout="", stderr="failed")]
        with pytest.raises(RuntimeError, match="relay update failed"):
            get_consumer(c.kind).apply(c, "x")
    assert len(run.call_args_list) == 2


def test_relay_reload_failure_is_reported():
    c = _relay_consumer()
    with patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run") as run:
        run.side_effect = [MagicMock(returncode=0, stdout="", stderr=""),      # probe
                           MagicMock(returncode=0, stdout="updated\n", stderr=""),  # write
                           MagicMock(returncode=1, stdout="", stderr="reload failed")]  # reload
        with pytest.raises(RuntimeError, match="Postfix reload failed"):
            get_consumer(c.kind).apply(c, "x")


def test_relay_dry_run_skips_all_subprocess():
    c = _relay_consumer(vw_item=True)
    with patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run") as run:
        status, target = get_consumer(c.kind).apply(c, SECRET, dry_run=True)
        assert status == "skipped"
        run.assert_not_called()
    assert SECRET not in target


def test_relay_shim_replaces_mapping_and_rejects_multiline(tmp_path):
    import os
    import subprocess
    import sys

    path = tmp_path / "postfix-sasl-password.cf"
    path.write_text("@smtp.example.test old-user:old\n@other.test keep:me\n")
    env = {**os.environ, "DMS_RELAY_PATH": str(path), "DMS_RELAY_DOMAIN": "smtp.example.test",
           "DMS_RELAY_USERNAME": "new-user"}
    result = subprocess.run([sys.executable, "-c", REMOTE_SHIM], input="new-password", text=True,
                            capture_output=True, env=env)
    assert result.returncode == 0, result.stderr
    text = path.read_text()
    assert "@smtp.example.test new-user:new-password" in text
    assert "old-user:old" not in text
    assert "@other.test keep:me" in text
    assert path.stat().st_mode & 0o777 == 0o600
    bad = subprocess.run([sys.executable, "-c", REMOTE_SHIM], input="one\ntwo", text=True,
                         capture_output=True, env=env)
    assert bad.returncode != 0


# --- vault username lookup (relay_vw_item_name) --------------------------


def _raw_listing(entries) -> MagicMock:
    return MagicMock(returncode=0, stdout=json.dumps(entries), stderr="")


def test_vault_username_reads_user_metadata_string(monkeypatch):
    """`rbw list --raw` yields item field `user` as a username metadata string."""
    monkeypatch.setenv("ROTATOR_VW_BIN", "rbw")
    entries = [
        {"id": "1", "name": "other-item", "user": "other@example.test"},
        {"id": "2", "name": VAULT_ITEM, "user": VAULT_USERNAME},
    ]
    calls = []

    def runner(argv, **kwargs):
        calls.append(list(argv))
        return _raw_listing(entries)

    username = relay_mod._vault_username(VAULT_ITEM, runner=runner)
    assert username == VAULT_USERNAME
    assert calls == [["rbw", "list", "--raw"]]
    # Only `list --raw` is ever invoked — never `rbw get` (which would
    # surface the secret value).
    assert all("get" not in call for call in calls)


def test_vault_username_no_match_fails_closed():
    with patch("secret_rotator.consumers.docker_mailserver_relay.shutil.which", return_value="rbw"):
        for item, entries in (
            ("missing-item", [{"id": "1", "name": "other", "user": "u@x"}]),
            ("dup-item", [
                {"id": "1", "name": "dup-item", "user": "a@x"},
                {"id": "2", "name": "dup-item", "user": "b@x"},
            ]),
        ):
            with pytest.raises(RuntimeError, match="exactly one matching vault item"):
                relay_mod._vault_username(item, runner=lambda argv, **kw: _raw_listing(entries))


def test_vault_username_rejects_missing_or_non_string_user():
    for entry in (
        {"id": "1", "name": "no-user", "password": "should-never-be-read"},
        {"id": "2", "name": "empty-user", "user": ""},
        {"id": "3", "name": "bad-user", "user": 42},
    ):
        with pytest.raises(RuntimeError, match="no username metadata"):
            relay_mod._vault_username(entry["name"],
                                      runner=lambda argv, **kw: _raw_listing([entry]))


def test_vault_username_invalid_or_nonlist_metadata_fails_closed():
    for stdout, match in (
        ("not json", "invalid vault metadata"),
        ('{"name": "obj"}', "invalid vault metadata"),
        ("null", "invalid vault metadata"),
    ):
        with pytest.raises(RuntimeError, match=match):
            relay_mod._vault_username(VAULT_ITEM,
                                      runner=lambda argv, **kw: MagicMock(returncode=0, stdout=stdout, stderr=""))


def test_vault_username_rbw_failure_fails_closed():
    with pytest.raises(RuntimeError, match="could not list vault metadata"):
        relay_mod._vault_username(VAULT_ITEM, runner=lambda argv, **kw: MagicMock(returncode=1, stdout="", stderr="locked"))


def test_vault_username_missing_rbw_binary_fails_closed(monkeypatch):
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    with patch("shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="requires rbw"):
            relay_mod._vault_username(VAULT_ITEM)


def test_vault_username_injected_runner_needs_no_local_rbw(monkeypatch):
    """CI runners have no rbw binary. An injected runner (tests) must not be
    gated on `shutil.which("rbw")` — that made the suite pass on the operator
    Mac and fail on Linux CI (pipeline 4779)."""
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)
    with patch("shutil.which", return_value=None):
        entries = [{"id": "1", "name": VAULT_ITEM, "user": "ocid1.user.oc1..fake"}]
        result = relay_mod._vault_username(VAULT_ITEM,
                                           runner=lambda argv, **kw: _raw_listing(entries))
    assert result == "ocid1.user.oc1..fake"


def test_relay_vault_path_resolves_username_and_emits_no_secret():
    """End-to-end vault path: resolved `user` metadata lands in the remote env
    (NOT the literal string `None` from consumer.relay_username), and the
    rotated secret only ever rides on the ssh stdin pipe."""
    c = _relay_consumer(vw_item=True)

    calls = []

    def fake_run(argv, **kwargs):
        calls.append((list(argv), kwargs))
        if argv[0] == "rbw":
            return _raw_listing([{"id": "1", "name": VAULT_ITEM, "user": VAULT_USERNAME}])
        return MagicMock(returncode=0, stdout="updated relay mapping\n", stderr="")

    with patch("secret_rotator.consumers.docker_mailserver_relay.shutil.which", return_value="rbw"), \
         patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run", side_effect=fake_run):
        status, target = get_consumer(c.kind).apply(c, SECRET)
    assert status == "ok"

    # Call 0: metadata-only listing (no item value fetched).
    assert calls[0][0] == ["rbw", "list", "--raw"]
    # Call 1: the in-container path probe (no secret in it either).
    assert "test -f /tmp/docker-mailserver/postfix-sasl-password.cf" in calls[1][0][-1]
    # Call 2: the ssh write — remote command carries the RESOLVED username.
    write_argv, write_kwargs = calls[2]
    remote_cmd = write_argv[-1]
    assert f"DMS_RELAY_USERNAME={VAULT_USERNAME}" in remote_cmd
    assert "None" not in remote_cmd  # regression: consumer.relay_username is None on this path
    # Call 3: postfix reload.
    assert "postfix reload" in calls[3][0][-1]

    # Secret hygiene across every argv and the target label.
    for argv, kwargs in calls:
        assert SECRET not in " ".join(argv)
        if "input" in kwargs:
            assert kwargs["input"] == SECRET
    assert SECRET not in target


def test_relay_explicit_username_takes_precedence_over_vault():
    c = Consumer(kind="docker_mailserver_relay", host="ubuntu@example", docker_container="incoming-mail",
                 relay_path="/tmp/docker-mailserver/postfix-sasl-password.cf",
                 relay_domain="agency.pandaops.studio", relay_username="explicit@example.test",
                 relay_vw_item_name=VAULT_ITEM)
    with patch("secret_rotator.consumers.docker_mailserver_relay.shutil.which", return_value="rbw"), \
         patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0, stdout="updated relay mapping\n", stderr="")
        get_consumer(c.kind).apply(c, SECRET)
    # No rbw call at all — explicit username wins.
    write_argv = run.call_args_list[1].args[0]  # call 0 is the path probe
    assert "explicit@example.test" in write_argv[-1]
    assert all(call[0][0] != "rbw" for call in run.call_args_list)


def test_relay_requires_username_source():
    c = Consumer(kind="docker_mailserver_relay", host="ubuntu@example", docker_container="incoming-mail",
                 relay_path="/tmp/docker-mailserver/postfix-sasl-password.cf",
                 relay_domain="agency.pandaops.studio")
    with pytest.raises(ValueError, match="relay_username or relay_vw_item_name"):
        get_consumer(c.kind).apply(c, SECRET)


def test_relay_refuses_username_with_unsupported_characters():
    c = _relay_consumer(vw_item=True)
    with patch("secret_rotator.consumers.docker_mailserver_relay.shutil.which", return_value="rbw"), \
         patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run") as run:
        # The bad value is what the vault would return — only rbw list runs
        # (the injected subprocess.run stands in for the rbw call here).
        run.return_value = _raw_listing([{"id": "1", "name": VAULT_ITEM, "user": "bad user@x"}])
        with pytest.raises(ValueError, match="unsupported characters"):
            get_consumer(c.kind).apply(c, SECRET)
    # Rejected before any ssh call.
    run.assert_called_once()


# --- dreamfyre/.240 inline guard (mirrors ssh_json_field / sqlite_field) --


@pytest.mark.parametrize("host", ["dreamfyre", "192.168.0.240", "d8vee@dreamfyre", "d8vee@192.168.0.240"])
def test_account_refuses_dreamfyre_hosts(host, monkeypatch):
    monkeypatch.setenv("PHONEBOOK_NEVER_SSH_HOSTS", "192.168.0.240,dreamfyre")
    c = Consumer(kind="docker_mailserver_account", host=host, docker_container="incoming-mail",
                 mailbox="a@example.test")
    with patch("secret_rotator.consumers.docker_mailserver_account.subprocess.run") as run:
        with pytest.raises(ValueError, match="never_ssh host"):
            get_consumer(c.kind).apply(c, SECRET)
        run.assert_not_called()


@pytest.mark.parametrize("host", ["dreamfyre", "192.168.0.240", "d8vee@dreamfyre", "d8vee@192.168.0.240"])
def test_relay_refuses_dreamfyre_hosts(host, monkeypatch):
    monkeypatch.setenv("PHONEBOOK_NEVER_SSH_HOSTS", "192.168.0.240,dreamfyre")
    c = Consumer(kind="docker_mailserver_relay", host=host, docker_container="incoming-mail",
                 relay_path="/tmp/docker-mailserver/postfix-sasl-password.cf",
                 relay_domain="agency.pandaops.studio", relay_username="relay@example.test")
    with patch("secret_rotator.consumers.docker_mailserver_relay.subprocess.run") as run:
        with pytest.raises(ValueError, match="never_ssh host"):
            get_consumer(c.kind).apply(c, SECRET)
        run.assert_not_called()
