"""gitlab_runner_config consumer tests — exercise the embedded shim against
sample config.toml content WITHOUT touching ssh.

Strategy: import REMOTE_SHIM, run it as a subprocess against a temp file.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from secret_rotator.consumers.gitlab_runner_config import (
    REMOTE_SHIM,
    GitlabRunnerConfigConsumer,
)
from secret_rotator.schema import Consumer


SAMPLE = """concurrent = 2
check_interval = 0

[[runners]]
  name = "pi5-arm64"
  url = "https://gitlab.pandaops.dev"
  id = 3
  token = "glrt-OLDTOKEN-FIRST"
  token_obtained_at = 2026-04-30T12:00:00Z
  executor = "docker"

[[runners]]
  name = "pi5-staging"
  url = "https://gitlab.pandaops.dev"
  id = 6
  token = "glrt-OLDTOKEN-SECOND"
  executor = "shell"
"""


def _run_shim(
    cfg_path: Path,
    new_token: str,
    *,
    runner_id: int | None = None,
    runner_desc: str = "",
) -> subprocess.CompletedProcess:
    env = {
        **os.environ,
        "CFG_PATH": str(cfg_path),
        "RUNNER_ID": str(runner_id) if runner_id is not None else "",
        "RUNNER_DESC": runner_desc,
    }
    return subprocess.run(
        [sys.executable, "-c", REMOTE_SHIM],
        input=new_token,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )


def test_shim_replaces_correct_runner(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(SAMPLE)
    r = _run_shim(cfg, "glrt-NEWTOKEN", runner_id=3)
    assert r.returncode == 0, r.stderr
    out = cfg.read_text()
    assert 'token = "glrt-NEWTOKEN"' in out
    # Other runner untouched
    assert 'token = "glrt-OLDTOKEN-SECOND"' in out
    # Old token gone
    assert 'glrt-OLDTOKEN-FIRST' not in out


def test_shim_replaces_second_runner(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(SAMPLE)
    r = _run_shim(cfg, "glrt-SECOND-NEW", runner_id=6)
    assert r.returncode == 0, r.stderr
    out = cfg.read_text()
    assert 'token = "glrt-SECOND-NEW"' in out
    assert 'token = "glrt-OLDTOKEN-FIRST"' in out


def test_shim_fails_when_runner_id_missing(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(SAMPLE)
    r = _run_shim(cfg, "glrt-X", runner_id=999)
    assert r.returncode == 4
    assert "id=999 not found" in r.stderr


def test_shim_fails_on_empty_token(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(SAMPLE)
    r = _run_shim(cfg, "", runner_id=3)
    assert r.returncode == 2
    assert "empty token" in r.stderr


# -- description-match (finding #4 follow-up) --


def test_shim_desc_mode_replaces_by_name(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(SAMPLE)
    r = _run_shim(cfg, "glrt-DESC-NEW", runner_desc="pi5-staging")
    assert r.returncode == 0, r.stderr
    out = cfg.read_text()
    assert 'token = "glrt-DESC-NEW"' in out
    # First runner untouched (different name)
    assert 'token = "glrt-OLDTOKEN-FIRST"' in out


def test_shim_desc_mode_not_found(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text(SAMPLE)
    r = _run_shim(cfg, "glrt-X", runner_desc="nonexistent")
    assert r.returncode == 4
    assert "desc='nonexistent' not found" in r.stderr


def test_shim_desc_mode_ambiguous(tmp_path):
    """Two [[runners]] blocks with same name → refuse (rotator can't pick)."""
    cfg = tmp_path / "config.toml"
    cfg.write_text(SAMPLE + """
[[runners]]
  name = "pi5-staging"
  url = "https://gitlab.pandaops.dev"
  id = 99
  token = "glrt-DUPE"
  executor = "shell"
""")
    r = _run_shim(cfg, "glrt-X", runner_desc="pi5-staging")
    assert r.returncode == 5
    assert "ambiguous" in r.stderr


def test_shim_desc_takes_precedence_over_id(tmp_path):
    """When both RUNNER_ID and RUNNER_DESC are set, desc wins (id is stale after re-register)."""
    cfg = tmp_path / "config.toml"
    cfg.write_text(SAMPLE)
    # Set both: RUNNER_ID points at id=3 (pi5-arm64), RUNNER_DESC at pi5-staging.
    # Desc should win → pi5-staging gets updated, not id=3 block.
    r = _run_shim(cfg, "glrt-DESC-WIN", runner_id=3, runner_desc="pi5-staging")
    assert r.returncode == 0, r.stderr
    out = cfg.read_text()
    assert 'token = "glrt-DESC-WIN"' in out
    # id=3 block (pi5-arm64) untouched
    assert 'token = "glrt-OLDTOKEN-FIRST"' in out


def test_consumer_validates_required_fields():
    c = Consumer(kind="gitlab_runner_config")
    with pytest.raises(ValueError, match="host"):
        GitlabRunnerConfigConsumer().apply(c, "glrt-x")


def test_consumer_dry_run():
    c = Consumer(
        kind="gitlab_runner_config",
        host="d8vee@192.168.0.242",
        env_path="/home/d8vee/gitlab-runner/config/config.toml",
        gitlab_runner_id=3,
    )
    s, label = GitlabRunnerConfigConsumer().apply(c, "glrt-x", dry_run=True)
    assert s == "skipped"
    assert "id=3" in label


def test_consumer_dry_run_desc_mode():
    c = Consumer(
        kind="gitlab_runner_config",
        host="d8vee@192.168.0.242",
        env_path="/home/d8vee/gitlab-runner/config/config.toml",
        gitlab_runner_description="pi5-staging",
    )
    s, label = GitlabRunnerConfigConsumer().apply(c, "glrt-x", dry_run=True)
    assert s == "skipped"
    assert "desc='pi5-staging'" in label


def test_consumer_requires_id_or_desc():
    c = Consumer(
        kind="gitlab_runner_config",
        host="d8vee@x",
        env_path="/etc/config.toml",
    )
    with pytest.raises(ValueError, match="gitlab_runner_description"):
        GitlabRunnerConfigConsumer().apply(c, "glrt-x")


def test_get_consumer_resolves():
    from secret_rotator.consumers import get_consumer
    assert isinstance(get_consumer("gitlab_runner_config"), GitlabRunnerConfigConsumer)
