"""`secret-rotate mint` guard tests (PAN-896).

The mint idempotency guard must FAIL CLOSED: it only proceeds to mint when the
vault item is affirmatively absent. 'present' → no-op; 'unknown' → abort. These
tests assert engine.rotate is NOT invoked in the no-op / abort paths — the
exact behaviour whose absence overwrote a live master key on 2026-05-29.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml
from typer.testing import CliRunner

from secret_rotator.cli import app
from secret_rotator.state import State

runner = CliRunner()


def _generate_secret(name: str = "demo-gen") -> dict:
    return {
        "name": name,
        "classification": "api",
        "provider": {"kind": "generate", "key_name": name, "generate_recipe": "alphanum", "length": 32},
        "consumers": [{"kind": "vw_entry", "vw_item_name": name, "vw_field": "password"}],
        "rotation": {"cadence_days": 180, "grace_period_sec": 0},
        "last_rotated": "2026-05-29",
        "locations": [{"host": "mac", "format": "rbw", "role": "source_of_truth", "vault_item": name}],
    }


@pytest.fixture
def manifest_path(tmp_path: Path) -> Path:
    p = tmp_path / "secrets-manifest.yaml"
    p.write_text(yaml.safe_dump({"schema_version": 1, "secrets": [_generate_secret()]}))
    return p


def _done_state() -> State:
    s = State(secret_name="demo-gen", step="done", started_at="2026-05-29T00:00:00+00:00")
    return s


def test_mint_present_is_noop_and_does_not_rotate(manifest_path):
    with patch("secret_rotator.providers.generate.vault_item_state", return_value="present"), \
         patch("secret_rotator.engine.RotationEngine.rotate") as mock_rotate:
        result = runner.invoke(app, ["mint", "demo-gen", "--manifest", str(manifest_path)])
    assert result.exit_code == 0, result.output
    assert "already minted" in result.output
    mock_rotate.assert_not_called()


def test_mint_unknown_aborts_fail_closed_and_does_not_rotate(manifest_path):
    with patch("secret_rotator.providers.generate.vault_item_state", return_value="unknown"), \
         patch("secret_rotator.engine.RotationEngine.rotate") as mock_rotate:
        result = runner.invoke(app, ["mint", "demo-gen", "--manifest", str(manifest_path)])
    assert result.exit_code == 5, result.output
    assert "Refusing to mint" in result.output
    mock_rotate.assert_not_called()


def test_mint_absent_proceeds_to_rotate(manifest_path):
    with patch("secret_rotator.providers.generate.vault_item_state", return_value="absent"), \
         patch("secret_rotator.engine.RotationEngine.rotate", return_value=_done_state()) as mock_rotate:
        result = runner.invoke(app, ["mint", "demo-gen", "--manifest", str(manifest_path)])
    assert result.exit_code == 0, result.output
    mock_rotate.assert_called_once()


def test_mint_force_skips_guard_and_rotates(manifest_path):
    # --force must NOT consult the guard at all (deliberate re-mint / overwrite).
    with patch("secret_rotator.providers.generate.vault_item_state") as mock_state, \
         patch("secret_rotator.engine.RotationEngine.rotate", return_value=_done_state()) as mock_rotate:
        result = runner.invoke(app, ["mint", "demo-gen", "--manifest", str(manifest_path), "--force"])
    assert result.exit_code == 0, result.output
    mock_state.assert_not_called()
    mock_rotate.assert_called_once()


def test_mint_dry_run_skips_guard(manifest_path):
    with patch("secret_rotator.providers.generate.vault_item_state") as mock_state, \
         patch("secret_rotator.engine.RotationEngine.rotate", return_value=_done_state()):
        result = runner.invoke(app, ["mint", "demo-gen", "--manifest", str(manifest_path), "--dry-run"])
    assert result.exit_code == 0, result.output
    mock_state.assert_not_called()


def test_mint_rejects_non_generate_kind(tmp_path: Path):
    p = tmp_path / "secrets-manifest.yaml"
    sec = _generate_secret("manualish")
    sec["provider"] = {"kind": "manual", "admin_key_ref": "vw://x", "key_name": "manualish"}
    p.write_text(yaml.safe_dump({"schema_version": 1, "secrets": [sec]}))
    with patch("secret_rotator.engine.RotationEngine.rotate") as mock_rotate:
        result = runner.invoke(app, ["mint", "manualish", "--manifest", str(p)])
    assert result.exit_code == 2, result.output
    assert "generate-kind" in result.output
    mock_rotate.assert_not_called()


def test_mint_requires_vw_entry_consumer(tmp_path: Path):
    p = tmp_path / "secrets-manifest.yaml"
    sec = _generate_secret("no-vault")
    sec["consumers"] = [{"kind": "file", "env_path": "x.env", "env_var": "X"}]
    sec["locations"] = []  # schema_version 1 only warns on missing mac SoT
    p.write_text(yaml.safe_dump({"schema_version": 1, "secrets": [sec]}))
    with patch("secret_rotator.engine.RotationEngine.rotate") as mock_rotate:
        result = runner.invoke(app, ["mint", "no-vault", "--manifest", str(p)])
    assert result.exit_code == 2, result.output
    assert "no vw_entry consumer" in result.output
    mock_rotate.assert_not_called()
