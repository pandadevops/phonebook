"""`secret-rotate manifest add-source` must FAIL CLOSED on an unknown vault state.

`_rbw_item_exists` is tri-state: True (present) / False (absent) / None (unknown —
rbw missing, vault locked, or the 30s timeout expired). Only True may proceed.

This command previously warned and CONTINUED on None, which is the one condition
under which the item's existence cannot be established — so the moment you could
not confirm the item existed was the moment the command would assert a
`role: source_of_truth` claim for it. `mint`, on the identical condition, aborts
with exit 5 (see tests/test_cli_mint.py). Both now fail closed.

These tests pin the manifest BYTES on the two abort paths, because the original
defect was a write, not a message.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from typer.testing import CliRunner

from secret_rotator.cli import app
from secret_rotator.manifest_manager import EXIT_VAULT_UNKNOWN

runner = CliRunner()


def _entry(name: str = "demo-existing") -> dict:
    return {
        "name": name,
        "classification": "api",
        "provider": {"kind": "manual", "key_name": name},
        "consumers": [{"kind": "vw_entry", "vw_item_name": name, "vw_field": "password"}],
        "rotation": {"cadence_days": 90, "grace_period_sec": 0},
        "last_rotated": "2026-05-29",
        "locations": [
            {"host": "mac", "format": "rbw", "role": "source_of_truth", "vault_item": name},
        ],
    }


@pytest.fixture
def manifest_path(tmp_path: Path) -> Path:
    p = tmp_path / "secrets-manifest.yaml"
    p.write_text(yaml.safe_dump({"schema_version": 1, "secrets": [_entry()]}, sort_keys=False))
    return p


def _names(manifest_path: Path) -> list[str]:
    raw = yaml.safe_load(manifest_path.read_text())
    return [s.get("name") for s in raw.get("secrets", [])]


def test_add_source_unknown_vault_state_aborts_fail_closed(manifest_path):
    """None (rbw missing / locked / timeout) must NOT append metadata."""
    before = manifest_path.read_bytes()
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=None):
        result = runner.invoke(
            app, ["manifest", "add-source", "new-item", "--manifest", str(manifest_path)]
        )
    assert result.exit_code == EXIT_VAULT_UNKNOWN, result.output
    assert "UNKNOWN" in result.output
    # The whole point: nothing was written.
    assert manifest_path.read_bytes() == before
    assert "new-item" not in _names(manifest_path)


def test_add_source_absent_vault_item_refuses(manifest_path):
    """False (affirmatively absent) must NOT append metadata."""
    before = manifest_path.read_bytes()
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=False):
        result = runner.invoke(
            app, ["manifest", "add-source", "new-item", "--manifest", str(manifest_path)]
        )
    assert result.exit_code == 3, result.output
    assert "NOT present" in result.output
    assert manifest_path.read_bytes() == before
    assert "new-item" not in _names(manifest_path)


def test_add_source_present_appends_metadata_only_entry(manifest_path):
    """True is the only state that may write."""
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        result = runner.invoke(
            app, ["manifest", "add-source", "new-item", "--manifest", str(manifest_path)]
        )
    assert result.exit_code == 0, result.output
    raw = yaml.safe_load(manifest_path.read_text())
    added = next(s for s in raw["secrets"] if s.get("name") == "new-item")
    loc = added["locations"][0]
    assert loc == {
        "host": "mac",
        "format": "rbw",
        "role": "source_of_truth",
        "vault_item": "new-item",
    }
    # Metadata only: no value-bearing field may be introduced.
    blob = yaml.safe_dump(added)
    assert "password" not in blob.lower().replace("vw_field", "")


def test_add_source_unknown_never_writes_even_when_entry_exists(manifest_path):
    """Regression: the orphan guard must hold on the update path too.

    An existing entry missing its Mac SoT is the exact case add-source exists to
    repair. If the probe is unknown we must decline to 'repair' it, because the
    repair asserts a backing item we could not verify.
    """
    # Strip the Mac SoT so the update path (not the create path) would be taken.
    raw = yaml.safe_load(manifest_path.read_text())
    raw["secrets"][0]["locations"] = [
        {"host": "pi5", "format": "env_var", "role": "consumer",
         "path": "/home/x.env", "var": "TOKEN"}
    ]
    manifest_path.write_text(yaml.safe_dump(raw, sort_keys=False))
    before = manifest_path.read_bytes()

    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=None):
        result = runner.invoke(
            app, ["manifest", "add-source", "demo-existing", "--manifest", str(manifest_path)]
        )
    assert result.exit_code == EXIT_VAULT_UNKNOWN, result.output
    assert manifest_path.read_bytes() == before
