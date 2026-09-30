"""PAN-766 — rotator MR re-entrancy guard + opt-in signed commits."""
from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

import secret_rotator.gitflow as gitflow


def _glab_mr_list_output(branches: list[str]) -> str:
    """Approximate glab mr list table output."""
    lines = ["Showing 2 open merge requests."]
    for i, b in enumerate(branches, start=900):
        lines.append(f"!{i}\tpandadevops/infra-manager!{i}\trotator: foo update\t(main) <- ({b})")
    return "\n".join(lines) + "\n"


def test_safe_secret_name_replaces_unsafe_chars():
    assert gitflow._safe_secret_name("a.b/c d") == "a-b-c-d"
    assert gitflow._safe_secret_name("pandaops-bot-token") == "pandaops-bot-token"


def test_find_open_rotator_mr_returns_none_when_no_glab(monkeypatch):
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: None)
    assert gitflow._find_open_rotator_mr(Path("/tmp"), "foo") is None


def test_find_open_rotator_mr_returns_none_on_glab_failure(monkeypatch):
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")
    fail = mock.MagicMock(returncode=1, stdout="", stderr="auth required")
    monkeypatch.setattr(gitflow.subprocess, "run", lambda *a, **kw: fail)
    assert gitflow._find_open_rotator_mr(Path("/tmp"), "foo") is None


def test_find_open_rotator_mr_finds_matching_branch(monkeypatch):
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")
    branch = "auto/rotator-foo-2026-06-01-abc123"
    ok = mock.MagicMock(returncode=0, stdout=_glab_mr_list_output([branch, "auto/rotator-bar-2026-06-01-deadbe"]), stderr="")
    monkeypatch.setattr(gitflow.subprocess, "run", lambda *a, **kw: ok)
    assert gitflow._find_open_rotator_mr(Path("/tmp"), "foo") == branch


def test_find_open_rotator_mr_skips_other_secrets(monkeypatch):
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")
    ok = mock.MagicMock(returncode=0, stdout=_glab_mr_list_output(["auto/rotator-bar-2026-06-01-deadbe"]), stderr="")
    monkeypatch.setattr(gitflow.subprocess, "run", lambda *a, **kw: ok)
    assert gitflow._find_open_rotator_mr(Path("/tmp"), "foo") is None


def test_open_mr_skips_when_existing_mr_found(monkeypatch, caplog):
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")
    existing = "auto/rotator-foo-2026-05-30-prior1"
    monkeypatch.setattr(gitflow, "_find_open_rotator_mr", lambda r, n: existing)
    create_call = mock.MagicMock(returncode=0, stdout="", stderr="")
    run_spy = mock.MagicMock(return_value=create_call)
    monkeypatch.setattr(gitflow.subprocess, "run", run_spy)
    with caplog.at_level("WARNING", logger="secret_rotator.gitflow"):
        gitflow._open_mr(Path("/tmp"), "auto/rotator-foo-2026-06-01-fresh1", "foo")
    # glab mr create must NOT be invoked
    assert run_spy.call_count == 0
    assert any("already exists" in rec.message for rec in caplog.records)


def test_open_mr_proceeds_when_no_existing(monkeypatch):
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")
    monkeypatch.setattr(gitflow, "_find_open_rotator_mr", lambda r, n: None)
    create_call = mock.MagicMock(returncode=0, stdout="", stderr="")
    run_spy = mock.MagicMock(return_value=create_call)
    monkeypatch.setattr(gitflow.subprocess, "run", run_spy)
    gitflow._open_mr(Path("/tmp"), "auto/rotator-foo-2026-06-01-fresh1", "foo")
    assert run_spy.call_count == 1
    argv = run_spy.call_args.args[0]
    assert argv[:3] == ["glab", "mr", "create"]


def test_open_mr_proceeds_when_existing_is_the_same_branch(monkeypatch):
    """Re-emit guard must not block when the only match IS the current branch
    (e.g. operator re-runs the credential-doc commit for the same rotation)."""
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")
    same = "auto/rotator-foo-2026-06-01-abc123"
    monkeypatch.setattr(gitflow, "_find_open_rotator_mr", lambda r, n: same)
    create_call = mock.MagicMock(returncode=0, stdout="", stderr="")
    run_spy = mock.MagicMock(return_value=create_call)
    monkeypatch.setattr(gitflow.subprocess, "run", run_spy)
    gitflow._open_mr(Path("/tmp"), same, "foo")
    assert run_spy.call_count == 1


def test_sign_commits_opt_in_via_env(monkeypatch):
    """ROTATOR_SIGN_COMMITS=1 must add `-S` to the commit argv."""
    monkeypatch.setenv("ROTATOR_SIGN_COMMITS", "1")
    captured = []

    def fake_run(repo_root, *args, check=True):
        captured.append(list(args))
        rc = mock.MagicMock(returncode=0, stdout="", stderr="")
        rc.stdout = "ok"
        return rc

    # Stub the whole flow at _run level
    monkeypatch.setattr(gitflow, "_run", fake_run)
    monkeypatch.setattr(gitflow, "_open_mr", lambda *a, **kw: None)
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")

    # Make status report dirty so commit path is taken
    real_run = gitflow._run
    def status_dirty(repo_root, *args, check=True):
        out = real_run(repo_root, *args, check=check)
        if args and args[0] == "status":
            out = mock.MagicMock(stdout=" M docs/security/rotation-events.md\n", returncode=0)
        elif args and args[0] == "diff":
            out = mock.MagicMock(returncode=1, stdout="", stderr="")
        else:
            out = mock.MagicMock(returncode=0, stdout="main\n", stderr="")
        return out
    monkeypatch.setattr(gitflow, "_run", status_dirty)

    # Use a real path with a real file so .exists() passes
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        target = repo / "docs" / "security" / "rotation-events.md"
        target.parent.mkdir(parents=True)
        target.write_text("seed\n")
        gitflow.commit_credential_docs(repo, [target], "foo")

    commit_argvs = [c for c in captured if c and c[0] == "commit"]
    assert any("-S" in argv for argv in commit_argvs), f"expected `-S` in: {commit_argvs}"


def test_sign_commits_default_off(monkeypatch):
    """Without ROTATOR_SIGN_COMMITS, no `-S` flag is added."""
    monkeypatch.delenv("ROTATOR_SIGN_COMMITS", raising=False)
    captured = []

    def status_dirty(repo_root, *args, check=True):
        if args and args[0] == "status":
            return mock.MagicMock(stdout=" M docs/security/rotation-events.md\n", returncode=0)
        if args and args[0] == "diff":
            return mock.MagicMock(returncode=1, stdout="", stderr="")
        if args and args[0] == "commit":
            captured.append(list(args))
        return mock.MagicMock(returncode=0, stdout="main\n", stderr="")

    monkeypatch.setattr(gitflow, "_run", status_dirty)
    monkeypatch.setattr(gitflow, "_open_mr", lambda *a, **kw: None)
    monkeypatch.setattr(gitflow.shutil, "which", lambda b: "/usr/bin/glab")

    import tempfile
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        target = repo / "docs" / "security" / "rotation-events.md"
        target.parent.mkdir(parents=True)
        target.write_text("seed\n")
        gitflow.commit_credential_docs(repo, [target], "foo")

    for argv in captured:
        assert "-S" not in argv, f"unexpected `-S` in: {argv}"
