"""rotate-due CLI tests (PAN-498 Phase 7 #5)."""
from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml
from typer.testing import CliRunner

from secret_rotator.cli import app
from secret_rotator.state import State, save_state


def _write_manifest(path: Path, secrets: list[dict]) -> None:
    path.write_text(yaml.safe_dump({"schema_version": 1, "secrets": secrets}))


def _local_secret(name: str, sops_path: str, last_rotated: date | None, cadence: int = 30) -> dict:
    s = {
        "name": name,
        "classification": "api",
        "provider": {"kind": "local", "length": 32, "charset": "base64"},
        "consumers": [
            {
                "kind": "sops",
                "sops_path": sops_path,
                "sops_field": "X",
            },
            {
                "kind": "rotation_log",
                "log_file": "rotation-events.md",
                "log_template": "default",
            },
        ],
        "rotation": {"cadence_days": cadence, "grace_period_sec": 0},
    }
    if last_rotated is not None:
        s["last_rotated"] = last_rotated.isoformat()
    return s


def _manual_secret(name: str, last_rotated: date) -> dict:
    return {
        "name": name,
        "classification": "api",
        "provider": {"kind": "manual", "admin_key_ref": "vw://item"},
        "consumers": [
            {"kind": "manual", "destination": "operator"},
            {
                "kind": "rotation_log",
                "log_file": "rotation-events.md",
                "log_template": "default",
            },
        ],
        "rotation": {"cadence_days": 30, "grace_period_sec": 0},
    } | {"last_rotated": last_rotated.isoformat()}


@pytest.fixture
def tmp_repo(tmp_path: Path) -> Path:
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "x.sops.yaml").write_text("X: placeholder\n")
    (tmp_path / "rotation-events.md").write_text("# log\n\n---\n")
    return tmp_path


def _runner_invoke(repo: Path, *args: str):
    runner = CliRunner()
    return runner.invoke(app, ["rotate-due", "--manifest", str(repo / "secrets-manifest.yaml"), *args])


def _summary_line(stdout: str) -> dict:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and "rotate_due_summary" in line:
            return json.loads(line)
    raise AssertionError(f"summary line not found in:\n{stdout}")


def test_no_overdue_emits_zero_summary(tmp_repo):
    today = date.today()
    _write_manifest(
        tmp_repo / "secrets-manifest.yaml",
        [_local_secret("fresh", "secrets/x.sops.yaml", today)],
    )
    res = _runner_invoke(tmp_repo)
    assert res.exit_code == 0
    s = _summary_line(res.stdout)
    assert s["due"] == 0
    assert s["rotated"] == 0
    assert s["auto"] is False


def test_dry_run_classifies_auto_capable(tmp_repo):
    overdue = date.today() - timedelta(days=60)
    _write_manifest(
        tmp_repo / "secrets-manifest.yaml",
        [_local_secret("stale", "secrets/x.sops.yaml", overdue)],
    )
    res = _runner_invoke(tmp_repo)
    assert res.exit_code == 0
    s = _summary_line(res.stdout)
    assert s["due"] == 1
    assert s["rotated"] == 0
    assert s["skipped"] == 0  # auto-eligible, not skipped on dry-run; only counts non-auto
    assert "stale" in res.stdout
    assert "auto" in res.stdout


def test_dry_run_skips_manual_kind(tmp_repo):
    overdue = date.today() - timedelta(days=60)
    _write_manifest(
        tmp_repo / "secrets-manifest.yaml",
        [_manual_secret("op-gated", overdue)],
    )
    res = _runner_invoke(tmp_repo)
    assert res.exit_code == 0
    s = _summary_line(res.stdout)
    assert s["due"] == 1
    assert s["skipped"] == 1
    assert "operator-gated" in res.stdout


def test_auto_rotates_local_overdue(tmp_repo):
    overdue = date.today() - timedelta(days=60)
    _write_manifest(
        tmp_repo / "secrets-manifest.yaml",
        [_local_secret("stale", "secrets/x.sops.yaml", overdue)],
    )
    sops_ok = patch(
        "secret_rotator.consumers.sops_consumer.subprocess.run",
        return_value=MagicMock(returncode=0, stderr=""),
    )
    with sops_ok:
        res = _runner_invoke(tmp_repo, "--auto")
    assert res.exit_code == 0
    s = _summary_line(res.stdout)
    assert s["rotated"] == 1
    assert s["failed"] == 0
    # Manifest got stamped.
    raw = yaml.safe_load((tmp_repo / "secrets-manifest.yaml").read_text())
    assert raw["secrets"][0]["last_rotated"] == date.today().isoformat()


def test_in_flight_state_marked_not_rotated(tmp_repo):
    overdue = date.today() - timedelta(days=60)
    _write_manifest(
        tmp_repo / "secrets-manifest.yaml",
        [_local_secret("stale", "secrets/x.sops.yaml", overdue)],
    )
    state_dir = tmp_repo / "tools" / "rotator" / ".state"
    state_dir.mkdir(parents=True, exist_ok=True)
    save_state(state_dir, State(secret_name="stale", step="created"))
    res = _runner_invoke(tmp_repo)
    assert res.exit_code == 0
    assert "in-flight" in res.stdout


def test_limit_caps_rotations(tmp_repo):
    overdue = date.today() - timedelta(days=60)
    _write_manifest(
        tmp_repo / "secrets-manifest.yaml",
        [
            _local_secret("a", "secrets/x.sops.yaml", overdue),
            _local_secret("b", "secrets/x.sops.yaml", overdue),
            _local_secret("c", "secrets/x.sops.yaml", overdue),
        ],
    )
    sops_ok = patch(
        "secret_rotator.consumers.sops_consumer.subprocess.run",
        return_value=MagicMock(returncode=0, stderr=""),
    )
    with sops_ok:
        res = _runner_invoke(tmp_repo, "--auto", "--limit", "1")
    assert res.exit_code == 0
    s = _summary_line(res.stdout)
    assert s["rotated"] == 1
    assert s["skipped"] == 2  # 2 hit "skipped (limit)"


def test_failed_rotation_exits_nonzero(tmp_repo):
    overdue = date.today() - timedelta(days=60)
    _write_manifest(
        tmp_repo / "secrets-manifest.yaml",
        [_local_secret("stale", "secrets/x.sops.yaml", overdue)],
    )
    sops_fail = patch(
        "secret_rotator.consumers.sops_consumer.subprocess.run",
        return_value=MagicMock(returncode=1, stderr="boom"),
    )
    with sops_fail:
        res = _runner_invoke(tmp_repo, "--auto")
    assert res.exit_code == 1
    s = _summary_line(res.stdout)
    assert s["failed"] >= 1
