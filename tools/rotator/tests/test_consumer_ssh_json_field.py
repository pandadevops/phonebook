"""ssh_json_field consumer tests — PAN-1113. SSH mocked; REMOTE_SHIM run for real."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from unittest import mock

import pytest

from secret_rotator.consumers.ssh_json_field import REMOTE_SHIM, SshJsonFieldConsumer
from secret_rotator.schema import Consumer


@pytest.fixture
def consumer() -> SshJsonFieldConsumer:
    return SshJsonFieldConsumer()


def _ok() -> Consumer:
    return Consumer(
        kind="ssh_json_field",
        host="d8vee@artemis",
        ssh_key="~/.ssh/artemis",
        json_path="~/.cache/tg-skill-router/secrets.json",
        json_field="tg-router-webhook-secret",
    )


# ---- consumer level (SSH mocked) ----

def test_dry_run_skips(consumer):
    with mock.patch("subprocess.run") as run:
        status, label = consumer.apply(_ok(), "v", dry_run=True)
    assert status == "skipped"
    assert "ssh-json:" in label and "tg-router-webhook-secret" in label
    run.assert_not_called()


def test_missing_field_rejected(consumer):
    c = Consumer(kind="ssh_json_field", host="d8vee@artemis")
    with pytest.raises(ValueError, match="requires host"):
        consumer.apply(c, "v")


def test_empty_value_rejected(consumer):
    with pytest.raises(ValueError, match="refuses empty value"):
        consumer.apply(_ok(), "")


def test_dreamfyre_refused(consumer, monkeypatch):
    monkeypatch.setenv("PHONEBOOK_NEVER_SSH_HOSTS", "192.168.0.240,dreamfyre")
    c = _ok()
    c.host = "d8vee@192.168.0.240"
    with pytest.raises(ValueError, match="refuses to SSH never_ssh host"):
        consumer.apply(c, "v")


def test_value_via_stdin_not_argv(consumer):
    run = mock.MagicMock(returncode=0, stdout="updated x", stderr="")
    with mock.patch("subprocess.run", return_value=run) as spy:
        status, _ = consumer.apply(_ok(), "super-secret-xyz")
    assert status == "ok"
    ssh_argv = spy.call_args_list[0].args[0]
    for tok in ssh_argv:
        assert "super-secret-xyz" not in tok, f"leak in argv: {tok}"
    assert spy.call_args_list[0].kwargs.get("input") == "super-secret-xyz"
    remote = ssh_argv[-1]
    assert "JSON_PATH=" in remote and "JSON_FIELD=" in remote


def test_ssh_failure_raises(consumer):
    fail = mock.MagicMock(returncode=255, stdout="", stderr="conn refused")
    with mock.patch("subprocess.run", return_value=fail):
        with pytest.raises(RuntimeError, match="ssh_json_field write failed"):
            consumer.apply(_ok(), "v")


# ---- shim level (run the actual REMOTE_SHIM string) ----

def _run_shim(path, field, stdin):
    return subprocess.run(
        [sys.executable, "-c", REMOTE_SHIM],
        input=stdin, text=True, capture_output=True,
        env={**os.environ, "JSON_PATH": str(path), "JSON_FIELD": field},
    )


def test_shim_sets_field_preserving_others(tmp_path):
    p = tmp_path / "secrets.json"
    p.write_text(json.dumps({"other": "keep", "tg-router-webhook-secret": "old"}))
    r = _run_shim(p, "tg-router-webhook-secret", "NEWVAL")
    assert r.returncode == 0, r.stderr
    data = json.loads(p.read_text())
    assert data["tg-router-webhook-secret"] == "NEWVAL"
    assert data["other"] == "keep"
    assert oct(p.stat().st_mode)[-3:] == "600"


def test_shim_creates_file_and_parent(tmp_path):
    p = tmp_path / "sub" / "secrets.json"
    r = _run_shim(p, "k", "V")
    assert r.returncode == 0, r.stderr
    assert json.loads(p.read_text()) == {"k": "V"}
    assert oct(p.stat().st_mode)[-3:] == "600"


def test_shim_rejects_empty_stdin(tmp_path):
    r = _run_shim(tmp_path / "secrets.json", "k", "   ")
    assert r.returncode == 2
    assert "empty value" in r.stderr


def test_shim_fails_loud_on_unparseable_existing(tmp_path):
    p = tmp_path / "secrets.json"
    p.write_text("{ not json")
    r = _run_shim(p, "k", "V")
    assert r.returncode == 3
    assert "unparseable" in r.stderr
    assert p.read_text() == "{ not json"  # original untouched (atomic)
