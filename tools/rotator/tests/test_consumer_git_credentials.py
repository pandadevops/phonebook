"""GitCredentialsConsumer tests — subprocess.run mocked.

PAN-954 — rotator gap-fill. Writes a line to a remote `~/.git-credentials`
file over SSH, matching git's native credential-store format:

    https://USER:TOKEN@HOST

Match key for replace is (scheme, username, host). Token piped via stdin
(never in argv) — same security model as ssh_env consumer.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.consumers.git_credentials import GitCredentialsConsumer
from secret_rotator.schema import Consumer


@pytest.fixture
def consumer() -> GitCredentialsConsumer:
    return GitCredentialsConsumer()


def _ok(stdout: str = "updated") -> MagicMock:
    return MagicMock(returncode=0, stdout=stdout, stderr="")


def test_dry_run_skips_subprocess(consumer: GitCredentialsConsumer):
    c = Consumer(
        kind="git_credentials",
        host="ubuntu@150.136.179.113",
        credential_path="/home/ubuntu/.git-credentials",
        credential_url_host="gitlab.pandaops.dev",
        credential_username="gitlab+deploy-token-4",
    )
    with patch("secret_rotator.consumers.git_credentials.subprocess.run") as mock_run:
        status, label = consumer.apply(c, "tok-value", dry_run=True)
    assert status == "skipped"
    assert "150.136.179.113" in label
    assert "gitlab.pandaops.dev" in label
    mock_run.assert_not_called()


def test_apply_pipes_value_via_stdin(consumer: GitCredentialsConsumer):
    c = Consumer(
        kind="git_credentials",
        host="ubuntu@150.136.179.113",
        ssh_key="~/.ssh/oci_ponetepilas",
        credential_path="/home/ubuntu/.git-credentials",
        credential_url_host="gitlab.pandaops.dev",
        credential_username="gitlab+deploy-token-4",
    )
    with patch("secret_rotator.consumers.git_credentials.subprocess.run") as mock_run:
        mock_run.return_value = _ok()
        status, _ = consumer.apply(c, "supersecret")
    assert status == "ok"
    call = mock_run.call_args
    # value reaches stdin only
    assert call.kwargs["input"] == "supersecret"
    argv = call.args[0]
    assert argv[0] == "ssh"
    # ssh_key path expanded — no literal ~ in argv
    assert "~" not in " ".join(argv)
    # value never appears in argv
    assert "supersecret" not in " ".join(argv)


def test_empty_value_rejected(consumer: GitCredentialsConsumer):
    c = Consumer(
        kind="git_credentials",
        host="h",
        credential_path="/p",
        credential_url_host="gitlab.example.com",
        credential_username="u",
    )
    with pytest.raises(ValueError, match="empty"):
        consumer.apply(c, "")


def test_missing_required_fields_rejected(consumer: GitCredentialsConsumer):
    # missing credential_path
    c = Consumer(
        kind="git_credentials",
        host="h",
        credential_url_host="gitlab.example.com",
        credential_username="u",
    )
    with pytest.raises(ValueError, match="credential_path"):
        consumer.apply(c, "v")


def test_missing_url_host_rejected(consumer: GitCredentialsConsumer):
    c = Consumer(
        kind="git_credentials",
        host="h",
        credential_path="/p",
        credential_username="u",
    )
    with pytest.raises(ValueError, match="credential_url_host"):
        consumer.apply(c, "v")


def test_missing_username_rejected(consumer: GitCredentialsConsumer):
    c = Consumer(
        kind="git_credentials",
        host="h",
        credential_path="/p",
        credential_url_host="gitlab.example.com",
    )
    with pytest.raises(ValueError, match="credential_username"):
        consumer.apply(c, "v")


def test_ssh_failure_raises(consumer: GitCredentialsConsumer):
    c = Consumer(
        kind="git_credentials",
        host="bad",
        credential_path="/p",
        credential_url_host="gitlab.example.com",
        credential_username="u",
    )
    with patch("secret_rotator.consumers.git_credentials.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=255, stdout="", stderr="connect failed")
        with pytest.raises(RuntimeError, match="ssh write failed"):
            consumer.apply(c, "v")


#: PATH for the simulated remote host in the `REMOTE_SHIM` tests below.
#:
#: The consumer ships this shim to a *remote* machine over SSH and runs it as
#: `python3 -c ...`, so these tests must exec a real interpreter — mocking
#: subprocess here would mean never exercising the shim at all.
#:
#: It has to be a realistic remote PATH. The previous literal, "/usr/bin:/bin",
#: worked on the dev Mac only because macOS ships /usr/bin/python3 as an Xcode
#: CLT stub. That is a property of the dev machine, not of the systems this
#: rotator targets: the official Python container images install into
#: /usr/local/bin, so in CI these four tests failed with
#: `FileNotFoundError: 'python3'`. /usr/local/bin is on the default PATH of
#: most Linux hosts too, so including it is the faithful simulation rather than
#: a test-only accommodation.
REMOTE_HOST_PATH = "/usr/local/bin:/usr/bin:/bin"


def test_remote_shim_replaces_existing_line(tmp_path):
    """Exercise the REMOTE_SHIM logic against a local file (no SSH).

    Pre-existing file contains a stale entry — shim must replace it
    in-place while preserving any unrelated lines.
    """
    from secret_rotator.consumers.git_credentials import REMOTE_SHIM

    cred_file = tmp_path / ".git-credentials"
    cred_file.write_text(
        "https://other-user:keep-me@github.com\n"
        "https://gitlab+deploy-token-4:OLD-TOKEN@gitlab.pandaops.dev\n"
        "https://third:also-keep@bitbucket.org\n"
    )

    import subprocess
    result = subprocess.run(
        ["python3", "-c", REMOTE_SHIM],
        env={
            "CRED_PATH": str(cred_file),
            "CRED_SCHEME": "https",
            "CRED_HOST": "gitlab.pandaops.dev",
            "CRED_USER": "gitlab+deploy-token-4",
            "PATH": REMOTE_HOST_PATH,
        },
        input="NEW-TOKEN",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    body = cred_file.read_text()
    lines = body.strip().split("\n")
    assert lines[0] == "https://other-user:keep-me@github.com"
    assert lines[1] == "https://gitlab+deploy-token-4:NEW-TOKEN@gitlab.pandaops.dev"
    assert lines[2] == "https://third:also-keep@bitbucket.org"
    # OLD-TOKEN must be gone
    assert "OLD-TOKEN" not in body


def test_remote_shim_appends_when_no_existing_line(tmp_path):
    from secret_rotator.consumers.git_credentials import REMOTE_SHIM
    import subprocess

    cred_file = tmp_path / ".git-credentials"
    cred_file.write_text("https://other:keep@github.com\n")
    result = subprocess.run(
        ["python3", "-c", REMOTE_SHIM],
        env={
            "CRED_PATH": str(cred_file),
            "CRED_SCHEME": "https",
            "CRED_HOST": "gitlab.pandaops.dev",
            "CRED_USER": "gitlab+deploy-token-4",
            "PATH": REMOTE_HOST_PATH,
        },
        input="NEW-TOKEN",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    body = cred_file.read_text()
    assert "https://other:keep@github.com" in body
    assert "https://gitlab+deploy-token-4:NEW-TOKEN@gitlab.pandaops.dev" in body


def test_remote_shim_creates_file_when_missing(tmp_path):
    """When ~/.git-credentials doesn't exist, shim creates it."""
    from secret_rotator.consumers.git_credentials import REMOTE_SHIM
    import subprocess

    cred_file = tmp_path / ".git-credentials"
    assert not cred_file.exists()
    result = subprocess.run(
        ["python3", "-c", REMOTE_SHIM],
        env={
            "CRED_PATH": str(cred_file),
            "CRED_SCHEME": "https",
            "CRED_HOST": "gitlab.pandaops.dev",
            "CRED_USER": "gitlab+deploy-token-4",
            "PATH": REMOTE_HOST_PATH,
        },
        input="NEW-TOKEN",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    body = cred_file.read_text()
    assert body.strip() == "https://gitlab+deploy-token-4:NEW-TOKEN@gitlab.pandaops.dev"
    # File should be created with 0600 perms (no group/other read)
    import stat
    mode = cred_file.stat().st_mode
    assert mode & stat.S_IRWXG == 0, f"group bits set: {oct(mode)}"
    assert mode & stat.S_IRWXO == 0, f"other bits set: {oct(mode)}"


def test_remote_shim_empty_token_fails(tmp_path):
    from secret_rotator.consumers.git_credentials import REMOTE_SHIM
    import subprocess

    cred_file = tmp_path / ".git-credentials"
    result = subprocess.run(
        ["python3", "-c", REMOTE_SHIM],
        env={
            "CRED_PATH": str(cred_file),
            "CRED_SCHEME": "https",
            "CRED_HOST": "gitlab.pandaops.dev",
            "CRED_USER": "gitlab+deploy-token-4",
            "PATH": REMOTE_HOST_PATH,
        },
        input="",
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2


def test_restart_commands_run_after(consumer: GitCredentialsConsumer):
    c = Consumer(
        kind="git_credentials",
        host="ubuntu@h",
        credential_path="/home/ubuntu/.git-credentials",
        credential_url_host="gitlab.pandaops.dev",
        credential_username="u",
        restart=[
            "cd /home/ubuntu/agent_response && git fetch origin",
        ],
    )
    with patch("secret_rotator.consumers.git_credentials.subprocess.run") as mock_run:
        mock_run.return_value = _ok()
        consumer.apply(c, "v")
    # First call = write, second = restart
    assert mock_run.call_count == 2
    second_argv = " ".join(mock_run.call_args_list[1].args[0])
    assert "git fetch origin" in second_argv
