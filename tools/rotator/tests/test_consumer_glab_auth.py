"""GlabAuthConsumer tests — subprocess.run mocked.

glab_auth re-syncs the glab CLI config (hidden consumer of
gitlab-pat-d8vee) by piping the new token to `glab auth login --stdin`,
then self-verifies via the `glab auth status` per-host block (lesson 166:
read the host block, never trust the exit code — gitlab.com being
unauthed makes the exit code ERROR even when the target host is fine).
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.consumers.glab_auth import GlabAuthConsumer
from secret_rotator.schema import Consumer

HOST = "gitlab.pandaops.dev"

STATUS_OK = (
    f"{HOST}\n"
    f"  ✓ Logged in to {HOST} as d8vee (.../config.yml)\n"
    f"  ✓ Token found: ****\n"
)
STATUS_OTHER_USER = (
    f"{HOST}\n"
    f"  ✓ Logged in to {HOST} as root (.../config.yml)\n"
)
STATUS_NOT_LOGGED = "gitlab.com\n  X Not logged in\n"


@pytest.fixture
def consumer() -> GlabAuthConsumer:
    return GlabAuthConsumer()


def test_requires_host(consumer: GlabAuthConsumer):
    c = Consumer(kind="glab_auth")
    with pytest.raises(ValueError, match="host"):
        consumer.apply(c, "tok")


def test_refuses_empty_value(consumer: GlabAuthConsumer):
    c = Consumer(kind="glab_auth", host=HOST)
    with pytest.raises(ValueError, match="empty"):
        consumer.apply(c, "")


def test_dry_run_skips_subprocess(consumer: GlabAuthConsumer):
    c = Consumer(kind="glab_auth", host=HOST)
    with patch("secret_rotator.consumers.glab_auth.subprocess.run") as mock_run:
        status, label = consumer.apply(c, "tok", dry_run=True)
    assert status == "skipped"
    assert HOST in label
    mock_run.assert_not_called()


def test_apply_pipes_value_via_stdin_not_argv(consumer: GlabAuthConsumer):
    c = Consumer(kind="glab_auth", host=HOST)
    with patch("secret_rotator.consumers.glab_auth.subprocess.run") as mock_run:
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout="", stderr=""),          # login
            MagicMock(returncode=0, stdout=STATUS_OK, stderr=""),   # status
        ]
        status, label = consumer.apply(c, "supersecret-token")
    assert status == "ok"
    assert label == f"glab_auth:{HOST}"
    login_call = mock_run.call_args_list[0]
    assert login_call.kwargs["input"] == "supersecret-token"
    login_argv = login_call.args[0]
    assert login_argv[:3] == ["glab", "auth", "login"]
    assert "--stdin" in login_argv
    assert HOST in login_argv
    # token must never appear in argv of either call
    for call in mock_run.call_args_list:
        assert "supersecret-token" not in " ".join(call.args[0])


def test_login_failure_raises(consumer: GlabAuthConsumer):
    c = Consumer(kind="glab_auth", host=HOST)
    with patch("secret_rotator.consumers.glab_auth.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="bad token")
        with pytest.raises(RuntimeError, match="glab auth login failed"):
            consumer.apply(c, "tok")


def test_status_not_logged_in_raises(consumer: GlabAuthConsumer):
    """Login rc=0 but status block does not confirm host → fail."""
    c = Consumer(kind="glab_auth", host=HOST)
    with patch("secret_rotator.consumers.glab_auth.subprocess.run") as mock_run:
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout=STATUS_NOT_LOGGED, stderr=""),
        ]
        with pytest.raises(RuntimeError, match="does not confirm"):
            consumer.apply(c, "tok")


def test_status_read_from_stderr_too(consumer: GlabAuthConsumer):
    """glab writes the status block to stderr on some versions."""
    c = Consumer(kind="glab_auth", host=HOST)
    with patch("secret_rotator.consumers.glab_auth.subprocess.run") as mock_run:
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=1, stdout="", stderr=STATUS_OK),  # ERROR exit, gitlab.com unauthed
        ]
        status, _ = consumer.apply(c, "tok")
    assert status == "ok"


def test_expected_user_mismatch_raises(consumer: GlabAuthConsumer):
    c = Consumer(kind="glab_auth", host=HOST, expected_user="d8vee")
    with patch("secret_rotator.consumers.glab_auth.subprocess.run") as mock_run:
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=0, stdout=STATUS_OTHER_USER, stderr=""),
        ]
        with pytest.raises(RuntimeError, match="identity"):
            consumer.apply(c, "tok")


def test_expected_user_match_ok(consumer: GlabAuthConsumer):
    c = Consumer(kind="glab_auth", host=HOST, expected_user="d8vee")
    with patch("secret_rotator.consumers.glab_auth.subprocess.run") as mock_run:
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout="", stderr=""),
            MagicMock(returncode=0, stdout=STATUS_OK, stderr=""),
        ]
        status, _ = consumer.apply(c, "tok")
    assert status == "ok"
