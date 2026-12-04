"""PAN-759 — rotator post-rotate commit flow: new-branch + MR, never --force, never main.

Spec authority: docs/superpowers/plans/2026-05-09-phonebook-credential-index.md
§A1 row 1 (L229) + §6 chain row 3 (L393). Reconcile:
docs/superpowers/specs/2026-05-19-pan759-premise-reconcile.md

These tests use a REAL local git repo + bare remote (no network) so the
hard safety invariants (no `--force`, never push `main`) are exercised
against real git semantics, not mocks. Provider `local` + consumers
`file`/`rotation_log` are all subprocess-free, so the engine's real git
flow runs unmocked — no global `subprocess.run` patch to clobber gitflow.
`glab` is forced absent, exercising the best-effort MR-open path.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from secret_rotator.engine import RotationEngine
from secret_rotator.schema import Manifest


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True, text=True, check=True,
    ).stdout.strip()


@pytest.fixture
def git_repo(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Real git work-repo + bare `origin` remote, seeded with manifest +
    rotation-events.md. Returns (manifest_path, events_path, state_dir).
    repo_root == tmp_path/work."""
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)],
                    check=True, capture_output=True)

    work = tmp_path / "work"
    work.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(work)],
                    check=True, capture_output=True)
    _git(work, "config", "user.email", "rotator-test@local")
    _git(work, "config", "user.name", "rotator-test")
    _git(work, "config", "commit.gpgsign", "false")
    # Neutralize the machine-global branch-block pre-commit hook that
    # `init.templateDir` (/Users/d8vee/.git-templates) seeds into EVERY fresh
    # repo, incl. pytest temp repos — it blocks commits to `main` and tripped
    # this fixture's `commit -m seed` at setup. The gitflow logic is the SUT,
    # not the hook; point the repo at an empty hooks dir for hermeticity.
    _empty_hooks = tmp_path / "empty-hooks"
    _empty_hooks.mkdir(exist_ok=True)
    _git(work, "config", "core.hooksPath", str(_empty_hooks))
    _git(work, "remote", "add", "origin", str(bare))

    (work / "secrets").mkdir()
    (work / "secrets" / "x.env").write_text("X=placeholder\n")

    events = work / "docs" / "security" / "rotation-events.md"
    events.parent.mkdir(parents=True)
    events.write_text("# Rotation events\n\n---\n")

    manifest_path = work / "secrets-manifest.yaml"
    manifest_path.write_text(yaml.safe_dump({
        "schema_version": 1,
        "secrets": [{
            "name": "alpha",
            "classification": "api",
            "provider": {"kind": "local", "length": 32, "charset": "base64"},
            "consumers": [
                {"kind": "file", "env_path": "secrets/x.env", "env_var": "X"},
                {"kind": "rotation_log",
                 "log_file": "docs/security/rotation-events.md"},
            ],
            "rotation": {"cadence_days": 30, "grace_period_sec": 0},
        }],
    }))

    _git(work, "add", "-A")
    _git(work, "commit", "-m", "seed")
    # Seed the bare remote's main without tripping any global pre-push hook
    # (push a non-protected ref then point HEAD) — bare is a plain dir remote.
    _git(work, "push", "origin", "HEAD:refs/heads/main")

    return manifest_path, events, work / ".state"


def _no_glab():
    """Force glab absent regardless of dev box, without clobbering other
    shutil.which lookups."""
    real = shutil.which
    return patch("secret_rotator.gitflow.shutil.which",
                 side_effect=lambda n, *a, **k: None if n == "glab" else real(n, *a, **k))


def _engine(manifest_path: Path, state_dir: Path) -> RotationEngine:
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    return RotationEngine(m, manifest_path, state_dir)


def test_commit_flow_creates_branch_and_commits_both_docs(git_repo):
    manifest_path, _, state_dir = git_repo
    work = manifest_path.parent

    with _no_glab():
        state = _engine(manifest_path, state_dir).rotate("alpha")

    assert state.step == "done"

    remote = _git(work, "ls-remote", "--heads", "origin")
    assert "refs/heads/auto/rotator-" in remote, remote
    assert "refs/heads/main" in remote

    branch = next(
        ln.split("refs/heads/")[1]
        for ln in remote.splitlines() if "refs/heads/auto/rotator-" in ln
    )
    changed = _git(work, "diff", "--name-only", "main", f"origin/{branch}")
    assert "secrets-manifest.yaml" in changed
    assert "docs/security/rotation-events.md" in changed


def test_commit_flow_never_force_and_never_targets_main(git_repo):
    """Hard invariant (acceptance #1). Spy every git argv the flow runs;
    the spy delegates to the real subprocess so git actually executes."""
    manifest_path, _, state_dir = git_repo

    real_run = subprocess.run
    seen: list[list[str]] = []

    def spy(argv, *a, **kw):
        if isinstance(argv, (list, tuple)) and argv and argv[0] == "git":
            seen.append(list(argv))
        return real_run(argv, *a, **kw)

    with _no_glab(), patch("secret_rotator.gitflow.subprocess.run",
                           side_effect=spy):
        _engine(manifest_path, state_dir).rotate("alpha")

    assert seen, "expected the commit flow to run git"

    # No git argv may ever force-push, anywhere.
    for argv in seen:
        assert "--force" not in argv, argv
        assert "-f" not in argv, argv
        assert "--force-with-lease" not in argv, argv

    # Every push targets an auto/rotator-* feature branch, never main.
    pushes = [a for a in seen if "push" in a]
    assert pushes, "expected at least one push"
    for argv in pushes:
        assert "main" not in argv, argv
        assert not any(str(t).endswith(":main") for t in argv), argv
        assert any(str(t).startswith("auto/rotator-") for t in argv), argv

    # Deterministic ordering: a `checkout -b auto/rotator-*` MUST precede the
    # first `commit`, and no `checkout main` may occur before it — i.e. the
    # commit is made on the feature branch, never on main. (Reading HEAD
    # after the fact is racy: the flow restores main in its finally block.)
    def _idx(pred):
        return next((i for i, a in enumerate(seen) if pred(a)), None)

    i_branch = _idx(lambda a: "checkout" in a and "-b" in a
                     and any(str(t).startswith("auto/rotator-") for t in a))
    i_commit = _idx(lambda a: "commit" in a)
    i_restore_main = _idx(lambda a: a[-2:] == ["checkout", "main"]
                          or (a[-1] == "main" and "checkout" in a and "-b" not in a))
    assert i_branch is not None, seen
    assert i_commit is not None, seen
    assert i_branch < i_commit, f"commit before feature branch: {seen}"
    if i_restore_main is not None:
        assert i_commit < i_restore_main, f"commit after main restore: {seen}"


def test_commit_flow_disabled_by_env(git_repo, monkeypatch):
    manifest_path, _, state_dir = git_repo
    work = manifest_path.parent
    monkeypatch.setenv("ROTATOR_NO_AUTOCOMMIT", "1")

    state = _engine(manifest_path, state_dir).rotate("alpha")

    assert state.step == "done"
    assert "auto/rotator-" not in _git(work, "ls-remote", "--heads", "origin")
    raw = yaml.safe_load(manifest_path.read_text())
    assert raw["secrets"][0]["last_rotated"] is not None


def test_push_failure_does_not_regress_rotation(git_repo):
    """Acceptance #4 spirit — a push hiccup must NOT fail a completed
    rotation (would risk re-rotating an already-rotated secret)."""
    manifest_path, _, state_dir = git_repo
    work = manifest_path.parent
    _git(work, "remote", "set-url", "origin", str(work / "nope.git"))

    with _no_glab():
        state = _engine(manifest_path, state_dir).rotate("alpha")

    assert state.step == "done"
    raw = yaml.safe_load(manifest_path.read_text())
    assert raw["secrets"][0]["last_rotated"] is not None


def test_mr_open_best_effort_when_glab_absent(git_repo):
    manifest_path, _, state_dir = git_repo
    work = manifest_path.parent

    with _no_glab():
        state = _engine(manifest_path, state_dir).rotate("alpha")

    assert state.step == "done"
    assert "auto/rotator-" in _git(work, "ls-remote", "--heads", "origin")


def test_commit_flow_restores_original_branch(git_repo):
    """Runner clone must be left on its original branch so the NEXT rotation
    branches from main, not a stacked rotator/* branch (re-entrancy)."""
    manifest_path, _, state_dir = git_repo
    work = manifest_path.parent
    assert _git(work, "rev-parse", "--abbrev-ref", "HEAD") == "main"

    with _no_glab():
        _engine(manifest_path, state_dir).rotate("alpha")

    assert _git(work, "rev-parse", "--abbrev-ref", "HEAD") == "main"


def test_called_process_error_logs_rc_cmd_stderr(git_repo, caplog, monkeypatch):
    """PAN-837 — when a checked git subprocess fails inside commit_credential_docs,
    the log line must include rc, cmd, and stderr tail so operator can diagnose."""
    from secret_rotator import gitflow

    manifest_path, events_path, _ = git_repo
    # Dirty the events file so status --porcelain has output (otherwise early-return).
    events_path.write_text(events_path.read_text() + "\n## synthetic delta\n")
    real_run = subprocess.run

    def boom_on_checkout(argv, *a, **kw):
        # Trip ONLY the `git checkout -b rotator/...` step with a synthetic
        # CalledProcessError carrying a known stderr tail.
        if "checkout" in argv and "-b" in argv:
            raise subprocess.CalledProcessError(
                returncode=128,
                cmd=argv,
                output="",
                stderr="fatal: a branch named 'rotator/synthetic' already exists\n",
            )
        return real_run(argv, *a, **kw)

    monkeypatch.setattr(gitflow.subprocess, "run", boom_on_checkout)
    caplog.set_level("ERROR", logger="secret_rotator.gitflow")

    result = gitflow.commit_credential_docs(
        repo_root=manifest_path.parent,
        paths=[events_path],
        secret_name="alpha",
    )

    assert result is None  # never raises, never lies about success
    log_text = " ".join(r.getMessage() for r in caplog.records)
    assert "CalledProcessError" in log_text
    assert "rc=128" in log_text
    assert "branch named 'rotator/synthetic' already exists" in log_text


def test_commit_message_has_no_skip_ci_trailer(git_repo):
    """Regression (2026-12-04): infra-manager requires a passing pipeline on
    every MR and rejects skipped pipelines, so a `[skip ci]` trailer made the
    auto/rotator-* credential-doc MR permanently unmergeable. The engine must
    never emit the trailer again."""
    manifest_path, _, state_dir = git_repo
    work = manifest_path.parent

    with _no_glab():
        state = _engine(manifest_path, state_dir).rotate("alpha")

    assert state.step == "done"

    remote = _git(work, "ls-remote", "--heads", "origin")
    branch = next(
        ln.split("refs/heads/")[1]
        for ln in remote.splitlines() if "refs/heads/auto/rotator-" in ln
    )
    msg = _git(work, "log", "-1", "--format=%B", f"origin/{branch}")
    assert "skip ci" not in msg.lower(), msg
    assert msg.startswith("chore(rotator): "), msg
