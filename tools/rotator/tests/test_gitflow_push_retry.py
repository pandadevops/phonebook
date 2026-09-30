"""Push-retry on transient failures (2026-06-24).

gitlab.pandaops.dev rides the CF tunnels, so a connector recreate (or any brief
tunnel blip) made the credential-doc `git push` 530 and strand the commit on a
local-only branch — orphan auto/rotator-* branches piled up. The push now
retries with backoff before giving up.
"""
from __future__ import annotations

import tempfile
from pathlib import Path
from unittest import mock

import secret_rotator.gitflow as gitflow


def _seed_repo(td: str) -> Path:
    repo = Path(td)
    target = repo / "docs" / "security" / "rotation-events.md"
    target.parent.mkdir(parents=True)
    target.write_text("seed\n")
    return repo


def _flow_run(push_result_for):
    """Build a fake _run: status dirty, diff staged, push via callback, else ok."""
    def fake_run(repo_root, *args, check=True):
        if args and args[0] == "status":
            return mock.MagicMock(stdout=" M docs/security/rotation-events.md\n", returncode=0)
        if args and args[0] == "diff":
            return mock.MagicMock(returncode=1, stdout="", stderr="")  # changes staged
        if args and args[0] == "push":
            return push_result_for()
        return mock.MagicMock(returncode=0, stdout="main\n", stderr="")
    return fake_run


def test_push_backoff_default_and_env_override(monkeypatch):
    monkeypatch.delenv("ROTATOR_PUSH_RETRY_BACKOFF", raising=False)
    assert gitflow._push_backoff_seconds() == [2.0, 4.0, 8.0]
    monkeypatch.setenv("ROTATOR_PUSH_RETRY_BACKOFF", "0,0,0")
    assert gitflow._push_backoff_seconds() == [0.0, 0.0, 0.0]
    monkeypatch.setenv("ROTATOR_PUSH_RETRY_BACKOFF", "garbage")
    assert gitflow._push_backoff_seconds() == [2.0, 4.0, 8.0]  # falls back


def test_push_retries_then_succeeds(monkeypatch):
    monkeypatch.setenv("ROTATOR_PUSH_RETRY_BACKOFF", "0,0,0")
    monkeypatch.setattr(gitflow.time, "sleep", lambda s: None)
    monkeypatch.setattr(gitflow, "_open_mr", lambda *a, **kw: None)
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")
    calls = {"n": 0}

    def push_result():
        calls["n"] += 1
        rc = 0 if calls["n"] >= 2 else 1  # fail first, succeed second
        return mock.MagicMock(returncode=rc, stdout="", stderr="HTTP 530")

    monkeypatch.setattr(gitflow, "_run", _flow_run(push_result))
    with tempfile.TemporaryDirectory() as td:
        repo = _seed_repo(td)
        branch = gitflow.commit_credential_docs(repo, [repo / "docs/security/rotation-events.md"], "foo")
    assert calls["n"] == 2  # retried exactly once
    assert branch is not None and branch.startswith("auto/rotator-foo-")


def test_push_gives_up_after_retries_returns_none(monkeypatch):
    monkeypatch.setenv("ROTATOR_PUSH_RETRY_BACKOFF", "0,0")  # 3 attempts total
    monkeypatch.setattr(gitflow.time, "sleep", lambda s: None)
    monkeypatch.setattr(gitflow, "_open_mr", lambda *a, **kw: None)
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")
    calls = {"n": 0}

    def push_result():
        calls["n"] += 1
        return mock.MagicMock(returncode=1, stdout="", stderr="HTTP 530")

    monkeypatch.setattr(gitflow, "_run", _flow_run(push_result))
    with tempfile.TemporaryDirectory() as td:
        repo = _seed_repo(td)
        branch = gitflow.commit_credential_docs(repo, [repo / "docs/security/rotation-events.md"], "foo")
    assert calls["n"] == 3  # initial + 2 retries
    assert branch is None  # orphan, recover by hand — never raises
