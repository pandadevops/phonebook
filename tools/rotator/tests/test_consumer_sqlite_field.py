"""sqlite_field consumer tests — PAN-845. All SSH/subprocess mocked."""
from __future__ import annotations

from unittest import mock

import pytest

from secret_rotator.consumers.sqlite_field import SqliteFieldConsumer
from secret_rotator.schema import Consumer


@pytest.fixture
def consumer() -> SqliteFieldConsumer:
    return SqliteFieldConsumer()


def _ok_kuma_consumer() -> Consumer:
    return Consumer(
        kind="sqlite_field",
        host="d8vee@192.168.0.241",
        ssh_key="~/.ssh/n8n_pi",
        sqlite_db_path="/app/data/kuma.db",
        docker_container="uptime-kuma",
        sqlite_table="notification",
        sqlite_key_column="name",
        sqlite_key_value="PonetePilas Bot",
        sqlite_value_column="config",
        sqlite_json_path="$.telegramBotToken",
    )


def test_dry_run_skips(consumer):
    c = _ok_kuma_consumer()
    with mock.patch("subprocess.run") as run:
        status, label = consumer.apply(c, "new-token", dry_run=True)
    assert status == "skipped"
    assert "sqlite:" in label
    assert "$.telegramBotToken" in label
    run.assert_not_called()


def test_missing_required_field_rejected(consumer):
    c = Consumer(kind="sqlite_field", host="d8vee@192.168.0.241")
    with pytest.raises(ValueError, match="sqlite_field consumer requires"):
        consumer.apply(c, "v")


def test_dreamfyre_host_refused(consumer, monkeypatch):
    monkeypatch.setenv("PHONEBOOK_NEVER_SSH_HOSTS", "192.168.0.240,dreamfyre")
    c = _ok_kuma_consumer()
    c.host = "d8vee@192.168.0.240"
    with pytest.raises(ValueError, match="refuses to SSH never_ssh host"):
        consumer.apply(c, "v")


def test_dreamfyre_hostname_alias_refused(consumer, monkeypatch):
    monkeypatch.setenv("PHONEBOOK_NEVER_SSH_HOSTS", "192.168.0.240,dreamfyre")
    c = _ok_kuma_consumer()
    c.host = "dreamfyre"
    with pytest.raises(ValueError, match="refuses to SSH never_ssh host"):
        consumer.apply(c, "v")


def test_apply_invokes_ssh_with_docker_exec(consumer):
    c = _ok_kuma_consumer()
    run = mock.MagicMock(returncode=0, stdout="1", stderr="")
    with mock.patch("subprocess.run", return_value=run) as spy:
        status, _ = consumer.apply(c, "new-token-value")
    assert status == "ok"
    ssh_argv = spy.call_args_list[0].args[0]
    assert ssh_argv[0] == "ssh"
    assert "BatchMode=yes" in ssh_argv
    assert ssh_argv[-2] == "d8vee@192.168.0.241"
    remote_cmd = ssh_argv[-1]
    assert "docker exec -i uptime-kuma" in remote_cmd
    assert "/app/data/kuma.db" in remote_cmd


def test_apply_passes_value_via_stdin_not_argv(consumer):
    """Critical safety property — secret must never reach argv/process list."""
    c = _ok_kuma_consumer()
    run = mock.MagicMock(returncode=0, stdout="1", stderr="")
    with mock.patch("subprocess.run", return_value=run) as spy:
        consumer.apply(c, "super-secret-token-123")
    # ssh argv must NOT contain the secret value
    ssh_argv = spy.call_args_list[0].args[0]
    for token in ssh_argv:
        assert "super-secret-token-123" not in token, f"leak in argv: {token}"
    # stdin must contain the value
    stdin = spy.call_args_list[0].kwargs.get("input", "")
    assert "super-secret-token-123" in stdin


def test_apply_runs_restart_commands_after_update(consumer):
    c = _ok_kuma_consumer()
    c.restart = ["docker restart uptime-kuma"]

    update_call = mock.MagicMock(returncode=0, stdout="1", stderr="")
    restart_call = mock.MagicMock(returncode=0, stdout="", stderr="")
    with mock.patch("subprocess.run", side_effect=[update_call, restart_call]) as spy:
        status, _ = consumer.apply(c, "v")
    assert status == "ok"
    assert spy.call_count == 2
    restart_argv = spy.call_args_list[1].args[0]
    assert restart_argv[-1] == "docker restart uptime-kuma"


def test_update_failure_raises(consumer):
    c = _ok_kuma_consumer()
    fail = mock.MagicMock(returncode=1, stdout="", stderr="no such table")
    with mock.patch("subprocess.run", return_value=fail):
        with pytest.raises(RuntimeError, match="sqlite_field UPDATE failed"):
            consumer.apply(c, "v")


def test_no_docker_runs_direct_sqlite(consumer):
    c = _ok_kuma_consumer()
    c.docker_container = None
    run = mock.MagicMock(returncode=0, stdout="1", stderr="")
    with mock.patch("subprocess.run", return_value=run) as spy:
        consumer.apply(c, "v")
    remote_cmd = spy.call_args_list[0].args[0][-1]
    assert "docker exec" not in remote_cmd
    assert remote_cmd.startswith("sqlite3 /app/data/kuma.db")


def test_zero_rows_fails_loud(consumer):
    """PAN-1108: sqlite3 exits 0 on a 0-row UPDATE — must fail-loud, not report ok."""
    c = _ok_kuma_consumer()
    zero = mock.MagicMock(returncode=0, stdout="0\n", stderr="")
    with mock.patch("subprocess.run", return_value=zero):
        with pytest.raises(RuntimeError, match="matched 0 rows"):
            consumer.apply(c, "v")


def test_unconfirmable_change_fails_loud(consumer):
    """No changes() count in output → cannot confirm the write → fail-loud."""
    c = _ok_kuma_consumer()
    blank = mock.MagicMock(returncode=0, stdout="", stderr="")
    with mock.patch("subprocess.run", return_value=blank):
        with pytest.raises(RuntimeError, match="could not confirm"):
            consumer.apply(c, "v")


def test_stdin_includes_changes_probe(consumer):
    """The fail-loud check requires SELECT changes() to be sent."""
    c = _ok_kuma_consumer()
    run = mock.MagicMock(returncode=0, stdout="1", stderr="")
    with mock.patch("subprocess.run", return_value=run) as spy:
        consumer.apply(c, "v")
    stdin = spy.call_args_list[0].kwargs.get("input", "")
    assert "SELECT changes();" in stdin
