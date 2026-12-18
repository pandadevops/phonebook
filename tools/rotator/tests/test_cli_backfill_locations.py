"""Tests for `secret-rotate audit backfill-locations` subcommand (PAN-762 Slice A.5)."""
from __future__ import annotations

import yaml
from typer.testing import CliRunner

from secret_rotator.cli import app


runner = CliRunner()


def _write_manifest(tmp_path, entries):
    path = tmp_path / "secrets-manifest.yaml"
    path.write_text(yaml.safe_dump({"schema_version": 1, "secrets": entries}, sort_keys=False))
    return path


def _vw_entry_secret(name="my-key", vw_item="my-key-item"):
    return {
        "name": name,
        "provider": {"kind": "manual"},
        "consumers": [
            {"kind": "vw_entry", "vw_item_name": vw_item},
        ],
    }


def _sops_secret(name="anthropic-key", sops_path=".secrets.yaml", sops_field="anthropic_api_key"):
    return {
        "name": name,
        "provider": {"kind": "manual"},
        "consumers": [
            {"kind": "sops", "sops_path": sops_path, "sops_field": sops_field},
        ],
    }


def _rotation_log_only_secret(name="log-only"):
    return {
        "name": name,
        "provider": {"kind": "manual"},
        "consumers": [
            {"kind": "rotation_log", "log_file": "docs/security/rotation-events.md"},
        ],
    }


def test_backfill_pass_entry_vw_entry(tmp_path):
    path = _write_manifest(tmp_path, [_vw_entry_secret()])
    result = runner.invoke(
        app,
        ["audit", "backfill-locations", "--manifest", str(path), "--dry-run"],
    )
    assert result.exit_code == 0, result.output
    assert "PASS my-key" in result.output
    assert "host=mac" in result.output
    assert "format=rbw" in result.output
    assert "role=source_of_truth" in result.output
    assert "vault_item=my-key-item" in result.output


def test_backfill_pass_entry_sops(tmp_path):
    path = _write_manifest(tmp_path, [_sops_secret()])
    result = runner.invoke(
        app,
        ["audit", "backfill-locations", "--manifest", str(path), "--dry-run"],
    )
    assert result.exit_code == 0, result.output
    assert "PASS anthropic-key" in result.output
    assert "host=mac" in result.output
    assert "format=sops" in result.output
    assert "role=source_of_truth" in result.output
    assert "path=.secrets.yaml" in result.output
    assert "key=anthropic_api_key" in result.output


def test_backfill_gap_entry_emits_todo(tmp_path):
    path = _write_manifest(tmp_path, [_rotation_log_only_secret()])
    result = runner.invoke(
        app,
        ["audit", "backfill-locations", "--manifest", str(path), "--dry-run"],
    )
    assert result.exit_code == 0, result.output
    assert "GAP" in result.output
    assert "log-only" in result.output
    assert "TODO" in result.output


def test_backfill_apply_writes_manifest(tmp_path):
    path = _write_manifest(tmp_path, [_vw_entry_secret()])
    result = runner.invoke(
        app,
        ["audit", "backfill-locations", "--manifest", str(path), "--apply"],
    )
    assert result.exit_code == 0, result.output
    data = yaml.safe_load(path.read_text())
    secrets = data["secrets"]
    assert len(secrets) == 1
    assert "locations" in secrets[0]
    locs = secrets[0]["locations"]
    assert len(locs) == 1
    assert locs[0]["vault_item"] == "my-key-item"
    assert locs[0]["host"] == "mac"
    assert locs[0]["format"] == "rbw"


def test_backfill_apply_idempotent(tmp_path):
    path = _write_manifest(tmp_path, [_vw_entry_secret()])
    r1 = runner.invoke(
        app, ["audit", "backfill-locations", "--manifest", str(path), "--apply"]
    )
    assert r1.exit_code == 0
    bytes1 = path.read_bytes()
    r2 = runner.invoke(
        app, ["audit", "backfill-locations", "--manifest", str(path), "--apply"]
    )
    assert r2.exit_code == 0
    bytes2 = path.read_bytes()
    assert bytes1 == bytes2


def _ssh_env_secret(name, host, env_path, env_var):
    """Secret with vw_entry SoT + ssh_env consumer (Consumer schema fields)."""
    return {
        "name": name,
        "provider": {"kind": "manual"},
        "consumers": [
            {"kind": "vw_entry", "vw_item_name": f"{name}-item"},
            {"kind": "ssh_env", "host": host, "env_path": env_path, "env_var": env_var},
        ],
    }


def test_backfill_pass_entry_ssh_env_ip_form(tmp_path, monkeypatch):
    """Consumer.host = 'user@IP' resolves to host-key via host_aliases."""
    cfg = tmp_path / "config.toml"
    cfg.write_text('[hosts.aliases]\n"192.168.0.242" = "pi5"\n')
    monkeypatch.setenv("PHONEBOOK_CONFIG", str(cfg))
    path = _write_manifest(
        tmp_path,
        [_ssh_env_secret("my-key", "d8vee@192.168.0.242", "/srv/.env", "MY_VAR")],
    )
    result = runner.invoke(
        app,
        ["audit", "backfill-locations", "--manifest", str(path), "--dry-run"],
    )
    assert result.exit_code == 0, result.output
    assert "host=pi5" in result.output
    assert "format=env_var" in result.output
    assert "path=/srv/.env" in result.output
    assert "var=MY_VAR" in result.output


def test_backfill_pass_entry_ssh_env_name_form(tmp_path, monkeypatch):
    """Bare host name (atlas) without user@ prefix resolves via host_aliases."""
    cfg = tmp_path / "config.toml"
    cfg.write_text('[hosts.aliases]\n"atlas" = "atlas"\n')
    monkeypatch.setenv("PHONEBOOK_CONFIG", str(cfg))
    path = _write_manifest(
        tmp_path,
        [_ssh_env_secret("my-key", "atlas", "/etc/atlas.env", "ATLAS_VAR")],
    )
    result = runner.invoke(
        app,
        ["audit", "backfill-locations", "--manifest", str(path), "--dry-run"],
    )
    assert result.exit_code == 0, result.output
    assert "host=atlas format=env_var" in result.output


def test_backfill_unrecognized_ssh_env_host_warns_skips(tmp_path):
    """PAN-762 — unknown ssh_env host MUST NOT silently map to pi5."""
    manifest = _write_manifest(tmp_path, [{
        "name": "my-key",
        "provider": {"kind": "manual"},
        "consumers": [
            {"kind": "vw_entry", "vw_item_name": "my-item"},
            {"kind": "ssh_env", "host": "192.168.99.99", "env_path": "/x", "env_var": "X"},
        ],
    }])
    result = runner.invoke(
        app,
        ["audit", "backfill-locations", "--manifest", str(manifest), "--dry-run"],
    )
    assert result.exit_code == 0, result.output
    # Should still PASS on vw_entry; ssh_env line should warn + skip.
    assert "WARN" in result.output
    assert "192.168.99.99" in result.output
    # No env_var Location written — would have appeared as "host=pi5 format=env_var"
    # under the old silent-fallback behaviour.
    assert "host=pi5 format=env_var" not in result.output


def test_backfill_sops_missing_field_warns_skips(tmp_path):
    """PAN-762 — sops consumer without sops_field must NOT emit Location(key=None)."""
    manifest = _write_manifest(tmp_path, [{
        "name": "incomplete-sops",
        "provider": {"kind": "manual"},
        "consumers": [
            {"kind": "vw_entry", "vw_item_name": "x"},
            {"kind": "sops", "sops_path": ".secrets.yaml"},  # no sops_field
        ],
    }])
    result = runner.invoke(
        app,
        ["audit", "backfill-locations", "--manifest", str(manifest), "--dry-run"],
    )
    assert result.exit_code == 0, result.output
    assert "WARN" in result.output
    assert "sops_field" in result.output
