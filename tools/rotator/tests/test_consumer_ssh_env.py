"""SshEnvConsumer tests — subprocess.run mocked."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.consumers.ssh_env import SshEnvConsumer
from secret_rotator.schema import Consumer


@pytest.fixture
def consumer() -> SshEnvConsumer:
    return SshEnvConsumer()


def test_dry_run_skips_subprocess(consumer: SshEnvConsumer):
    c = Consumer(
        kind="ssh_env",
        host="d8vee@192.168.0.241",
        env_path="/home/d8vee/foo.env",
        env_var="TOKEN",
    )
    with patch("secret_rotator.consumers.ssh_env.subprocess.run") as mock_run:
        status, label = consumer.apply(c, "v", dry_run=True)
    assert status == "skipped"
    assert "192.168.0.241" in label
    mock_run.assert_not_called()


def test_apply_pipes_value_via_stdin(consumer: SshEnvConsumer):
    c = Consumer(
        kind="ssh_env",
        host="d8vee@192.168.0.241",
        ssh_key="~/.ssh/n8n_pi",
        env_path="/home/d8vee/foo.env",
        env_var="TOKEN",
    )
    with patch("secret_rotator.consumers.ssh_env.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="updated TOKEN\n", stderr="")
        status, _ = consumer.apply(c, "supersecret")
    assert status == "ok"
    call = mock_run.call_args
    assert call.kwargs["input"] == "supersecret"
    argv = call.args[0]
    assert argv[0] == "ssh"
    # ssh_key path expanded — no literal ~
    assert "~" not in " ".join(argv)
    # value never appears in argv
    assert "supersecret" not in " ".join(argv)


def test_value_template_renders_url(consumer: SshEnvConsumer):
    """PAN-815 — value_template renders new_value into URL form before stdin pipe."""
    c = Consumer(
        kind="ssh_env",
        host="d8vee@192.168.0.243",
        env_path="/home/d8vee/agent_response/deploy/atlas/staging.env",
        env_var="DATABASE_URL",
        value_template="postgresql://user:{value}@35.237.247.204:5432/db",
    )
    with patch("secret_rotator.consumers.ssh_env.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout="updated DATABASE_URL\n", stderr="")
        status, _ = consumer.apply(c, "NEWPW")
    assert status == "ok"
    call = mock_run.call_args
    assert call.kwargs["input"] == "postgresql://user:NEWPW@35.237.247.204:5432/db"
    argv = call.args[0]
    assert "NEWPW" not in " ".join(argv)
    assert "postgresql" not in " ".join(argv)


def test_value_template_missing_placeholder_rejected(consumer: SshEnvConsumer):
    c = Consumer(
        kind="ssh_env",
        host="d8vee@h",
        env_path="/x.env",
        env_var="K",
        value_template="no-placeholder-here",
    )
    with pytest.raises(ValueError, match="value.*placeholder"):
        consumer.apply(c, "v")


def test_ssh_failure_raises(consumer: SshEnvConsumer):
    c = Consumer(
        kind="ssh_env",
        host="d8vee@bad",
        env_path="/x.env",
        env_var="K",
    )
    with patch("secret_rotator.consumers.ssh_env.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=255, stdout="", stderr="connect failed")
        with pytest.raises(RuntimeError, match="ssh write failed"):
            consumer.apply(c, "v")


def test_restart_commands_run_after(consumer: SshEnvConsumer):
    c = Consumer(
        kind="ssh_env",
        host="d8vee@host",
        env_path="/x.env",
        env_var="K",
        restart=["docker compose restart svc"],
    )
    calls = []
    def fake_run(*args, **kwargs):
        calls.append(args[0])
        return MagicMock(returncode=0, stdout="", stderr="")
    with patch("secret_rotator.consumers.ssh_env.subprocess.run", side_effect=fake_run):
        consumer.apply(c, "v")
    # one ssh-write + one restart
    assert len(calls) == 2
    assert "docker compose restart svc" in " ".join(calls[1])


def test_empty_value_rejected(consumer: SshEnvConsumer):
    c = Consumer(
        kind="ssh_env",
        host="h",
        env_path="/x.env",
        env_var="K",
    )
    with pytest.raises(ValueError, match="empty"):
        consumer.apply(c, "")


def test_missing_fields_rejected(consumer: SshEnvConsumer):
    c = Consumer(kind="ssh_env", env_var="K")
    with pytest.raises(ValueError, match="host"):
        consumer.apply(c, "v")


def test_remote_shim_replaces_all_duplicate_keys(tmp_path):
    """REMOTE_SHIM must update every occurrence of a duplicate key (count=0)."""
    import os, subprocess, sys, textwrap
    from secret_rotator.consumers.ssh_env import REMOTE_SHIM

    env_file = tmp_path / "test.env"
    env_file.write_text("DATABASE_URL=old1\nOTHER=x\nDATABASE_URL=old2\n")

    env = {**os.environ, "ENV_PATH": str(env_file), "ENV_KEY": "DATABASE_URL"}
    result = subprocess.run(
        [sys.executable, "-c", REMOTE_SHIM],
        input="newpass",
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    content = env_file.read_text()
    assert content.count("DATABASE_URL=") == 2
    assert "DATABASE_URL=old1" not in content
    assert "DATABASE_URL=old2" not in content
    assert content.count("DATABASE_URL=newpass") == 2
