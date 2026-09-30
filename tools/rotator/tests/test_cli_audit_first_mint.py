"""audit first-mint CLI tests (finding #7)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import yaml
from typer.testing import CliRunner

from secret_rotator.cli import app


runner = CliRunner()


def _write_manifest(tmp_path: Path, secrets_list: list[dict]) -> Path:
    p = tmp_path / "secrets-manifest.yaml"
    p.write_text(yaml.safe_dump({"schema_version": 2, "secrets": secrets_list}))
    return p


def _mk_secret(name: str, last_rotated, vw_item: str | None) -> dict:
    consumers = []
    if vw_item:
        consumers.append({"kind": "vw_entry", "vw_item_name": vw_item})
    return {
        "name": name,
        "owner": "drmejia",
        "classification": "api",
        "last_rotated": last_rotated,
        "consumers": consumers,
    }


def test_no_candidates_when_all_rotated(tmp_path: Path):
    m = _write_manifest(tmp_path, [
        _mk_secret("alpha", "2026-06-01", "alpha-vault"),
        _mk_secret("beta", "2026-06-10", "beta-vault"),
    ])
    list_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="alpha-vault\nbeta-vault\n", stderr="")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", return_value=list_ok):
        result = runner.invoke(app, ["audit", "first-mint", "--manifest", str(m), "--json"])
    assert result.exit_code == 0
    body = json.loads(result.stdout)
    assert body["summary"]["needs_first_mint"] == 0


def test_flags_null_rotated_missing_from_vault(tmp_path: Path):
    m = _write_manifest(tmp_path, [
        _mk_secret("alpha", "2026-06-01", "alpha-vault"),
        _mk_secret("brand-new", None, "brand-new-vault"),
        _mk_secret("also-new", None, "also-new-vault"),
    ])
    # vault has alpha-vault only — both null-rotated items missing
    list_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="alpha-vault\n", stderr="")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", return_value=list_ok):
        result = runner.invoke(app, ["audit", "first-mint", "--manifest", str(m), "--json"])
    assert result.exit_code == 1  # exit-non-zero when needs-mint > 0
    body = json.loads(result.stdout)
    names = {c["name"] for c in body["candidates"] if c["needs_first_mint"]}
    assert names == {"brand-new", "also-new"}


def test_null_rotated_present_in_vault_not_flagged(tmp_path: Path):
    m = _write_manifest(tmp_path, [
        _mk_secret("new-but-stored", None, "new-but-stored-vault"),
    ])
    # vault contains it — already minted out-of-band, just hasn't been rotated yet
    list_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="new-but-stored-vault\n", stderr="")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", return_value=list_ok):
        result = runner.invoke(app, ["audit", "first-mint", "--manifest", str(m), "--json"])
    assert result.exit_code == 0
    body = json.loads(result.stdout)
    assert body["summary"]["needs_first_mint"] == 0


def test_no_vw_entry_consumer_skipped(tmp_path: Path):
    """Entries without a vw_entry consumer are not first-mint candidates."""
    m = _write_manifest(tmp_path, [
        _mk_secret("ci-var-only", None, None),  # no vw_entry → skip
    ])
    list_ok = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", return_value=list_ok):
        result = runner.invoke(app, ["audit", "first-mint", "--manifest", str(m), "--json"])
    assert result.exit_code == 0
    body = json.loads(result.stdout)
    assert body["summary"]["total_null_rotated"] == 0


def test_no_probe_flag_marks_all_unverified(tmp_path: Path):
    """--no-probe treats every null-rotated vw_entry as needing first-mint."""
    m = _write_manifest(tmp_path, [
        _mk_secret("brand-new", None, "brand-new-vault"),
    ])
    result = runner.invoke(app, ["audit", "first-mint", "--manifest", str(m), "--json", "--no-probe"])
    assert result.exit_code == 1
    body = json.loads(result.stdout)
    assert body["summary"]["probed"] is False
    assert body["summary"]["needs_first_mint"] == 1


def test_probe_failure_degrades_to_unverified(tmp_path: Path):
    """If rbw probe fails, surface degraded mode + flag all null-rotated as unverified."""
    m = _write_manifest(tmp_path, [
        _mk_secret("brand-new", None, "brand-new-vault"),
    ])
    list_fail = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="locked")
    with patch("shutil.which", return_value="rbw"), \
         patch("subprocess.run", return_value=list_fail):
        result = runner.invoke(app, ["audit", "first-mint", "--manifest", str(m), "--json"])
    assert result.exit_code == 1
    body = json.loads(result.stdout)
    assert body["probe_error"] == "rbw list exit 1"
    assert body["summary"]["needs_first_mint"] == 1
