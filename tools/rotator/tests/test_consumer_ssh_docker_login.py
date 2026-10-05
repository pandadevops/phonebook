"""ssh_docker_login consumer tests."""
from __future__ import annotations

import subprocess
from unittest.mock import patch

import pytest

from secret_rotator.consumers.ssh_docker_login import SshDockerLoginConsumer
from secret_rotator.schema import Consumer


def _consumer() -> Consumer:
    return Consumer(
        kind="ssh_docker_login",
        host="user@example",
        ssh_key="~/.ssh/example",
        docker_registry="iad.ocir.io",
        docker_username_ref="env://TEST_DOCKER_USERNAME",
        docker_verify_image="iad.ocir.io/namespace/repo:main",
        docker_config_path="~/.docker/config.json",
    )


def test_token_is_ssh_stdin_only(monkeypatch):
    monkeypatch.setenv("TEST_DOCKER_USERNAME", "namespace/user")
    result = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    with patch("subprocess.run", return_value=result) as run:
        status, _ = SshDockerLoginConsumer().apply(_consumer(), "stdin-only-value")

    assert status == "ok"
    argv = run.call_args.args[0]
    remote_command = argv[-1]
    assert run.call_args.kwargs["input"] == "stdin-only-value"
    assert "stdin-only-value" not in " ".join(argv)
    assert "env" not in run.call_args.kwargs
    assert "--password-stdin" in remote_command
    assert "docker --config" in remote_command
    assert " pull " in remote_command
    assert "mktemp -d" in remote_command
    assert "chmod 600" in remote_command
    assert "<<" not in remote_command


def test_dry_run_never_resolves_username_or_ssh():
    with patch(
        "secret_rotator.consumers.ssh_docker_login._resolve_username"
    ) as resolve, patch("subprocess.run") as run:
        status, label = SshDockerLoginConsumer().apply(
            _consumer(), "value", dry_run=True
        )
    assert status == "skipped"
    assert "iad.ocir.io" in label
    resolve.assert_not_called()
    run.assert_not_called()


def test_verify_image_must_match_registry(monkeypatch):
    monkeypatch.setenv("TEST_DOCKER_USERNAME", "namespace/user")
    consumer = _consumer().model_copy(
        update={"docker_verify_image": "other.example/repo:main"}
    )
    with pytest.raises(ValueError, match="must belong"):
        SshDockerLoginConsumer().apply(consumer, "value")


def test_get_consumer_resolves():
    from secret_rotator.consumers import get_consumer

    assert isinstance(get_consumer("ssh_docker_login"), SshDockerLoginConsumer)
