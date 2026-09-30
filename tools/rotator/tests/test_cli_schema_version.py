"""`secret-rotate schema-version` must actually read the manifest and be able to fail.

It previously printed a hardcoded `1` from an f-string with no placeholder,
imported `Manifest` without ever instantiating it, never opened the manifest,
and exited 0 unconditionally. So it reported a version the repo does not use (the
live manifest declares 2) and could not fail — a validation command in the costume
of a no-op.

These tests kill that regression two ways: the declared version must be echoed
back (a hardcoded literal cannot echo 2), and a manifest newer than the rotator
implements must exit non-zero.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from secret_rotator.cli import MAX_KNOWN_SCHEMA_VERSION, app

runner = CliRunner()


def _secret(name: str = "demo-sot") -> dict:
    # A Mac SoT is mandatory at schema_version >= 2 (the invariant under test).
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


def _manifest(tmp_path: Path, schema_version: int) -> Path:
    p = tmp_path / f"secrets-manifest-v{schema_version}.yaml"
    p.write_text(
        yaml.safe_dump(
            {"schema_version": schema_version, "secrets": [_secret()]}, sort_keys=False
        )
    )
    return p


def test_echoes_the_declared_version_rather_than_a_literal(tmp_path):
    """A hardcoded 1 cannot echo 2. This is the regression that matters."""
    p = _manifest(tmp_path, 2)
    result = runner.invoke(app, ["schema-version", "--manifest", str(p)])
    assert result.exit_code == 0, result.output
    assert f"Manifest schema version: {2}" in result.output
    assert f"Max supported by this rotator: {MAX_KNOWN_SCHEMA_VERSION}" in result.output


def test_reports_the_sot_invariant_as_active_at_v2(tmp_path):
    p = _manifest(tmp_path, 2)
    result = runner.invoke(app, ["schema-version", "--manifest", str(p)])
    assert result.exit_code == 0, result.output
    assert "active" in result.output


def test_fails_when_manifest_is_newer_than_the_rotator(tmp_path):
    """The command must be able to fail — that is what a version check is for."""
    p = _manifest(tmp_path, MAX_KNOWN_SCHEMA_VERSION + 1)
    result = runner.invoke(app, ["schema-version", "--manifest", str(p)])
    assert result.exit_code == 4, result.output
    assert "FAIL" in result.output
    # rich hard-wraps at terminal width, so compare on collapsed whitespace.
    assert "upgrade the rotator" in " ".join(result.output.split())


def test_fails_on_unreadable_manifest(tmp_path):
    p = tmp_path / "nope.yaml"
    p.write_text("schema_version: 2\nsecrets: [{name: broken}]\n")  # missing required fields
    result = runner.invoke(app, ["schema-version", "--manifest", str(p)])
    assert result.exit_code == 2, result.output
    assert "failed validation" in result.output


def test_missing_manifest_file_exits_two(tmp_path):
    result = runner.invoke(
        app, ["schema-version", "--manifest", str(tmp_path / "absent.yaml")]
    )
    assert result.exit_code == 2, result.output
    assert "Manifest not found" in result.output
