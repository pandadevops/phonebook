# SPDX-License-Identifier: Apache-2.0
"""Tests for v0.2 interoperability, platform helpers, interconnects, and runner."""
from __future__ import annotations

import io
import json
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import MagicMock

from phonebook._platform import acquire_file_lock, runtime_dir, sanitize_secret_stdin
from phonebook.interop import cmd_hook, cmd_integrate
from secret_rotator.engine import RotationEngine
from secret_rotator.interconnects import GenerationRecord
from secret_rotator.interconnects.local import LocalSqliteInterconnect
from secret_rotator.interconnects.sops import SopsInterconnect
from secret_rotator.interconnects.vaultwarden import VaultwardenInterconnect
from secret_rotator.runner import plan_due_for_host, service_manage, watchdog_check
from secret_rotator.schema import Consumer, Location, Manifest, Provider, Rotation, Secret


def test_platform_helpers(tmp_path: Path, monkeypatch):
    assert sanitize_secret_stdin(b"tok_abc\r\n") == "tok_abc"
    assert sanitize_secret_stdin("tok_xyz\n") == "tok_xyz"
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "rt"))
    rt = runtime_dir("phonebook")
    assert rt.is_dir()
    lock = tmp_path / "test.lock"
    with acquire_file_lock(lock):
        assert lock.exists()


def test_hook_pre_tool_blocks_unsafe_and_allows_safe(monkeypatch, capsys):
    for bad in ("cat .env", "set -x && echo hi", "phonebook use mykey -- env"):
        monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"tool_input": {"command": bad}})))
        rc = cmd_hook("pre-tool")
        assert rc == 2
        out = json.loads(capsys.readouterr().out)
        assert out["decision"] == "deny"

    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"tool_input": {"command": "phonebook find gitlab"}})))
    assert cmd_hook("pre-tool") == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "allow"


def test_hook_post_tool_warns_without_echoing_secret(monkeypatch, capsys):
    fake_tok = "ghp_" + "x" * 24
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"output": f"leak: {fake_tok}"})))
    rc = cmd_hook("post-tool")
    assert rc == 1
    raw = capsys.readouterr().out
    assert fake_tok not in raw
    parsed = json.loads(raw)
    assert parsed["decision"] == "warn"
    assert parsed["findings"][0]["label"] == "github-token"


def test_integrate_dry_run_and_cli_json(tmp_path: Path, capsys):
    assert cmd_integrate("universal", dry_run=True) == 0
    assert "[dry-run]" in capsys.readouterr().out

    manifest = tmp_path / "secrets-manifest.yaml"
    doc = tmp_path / "PHONEBOOK.md"
    manifest.write_text(
        "schema_version: 2\nsecrets:\n"
        "  - name: demo-api-key\n"
        "    provider: {kind: generate, generate_recipe: alphanum}\n"
        "    locations: [{host: linux-box, format: sops, role: source_of_truth, path: s.yaml, key: k}]\n"
        "    consumers: [{kind: rotation_log, log_file: rotation-events.md}]\n"
    )
    doc.write_text("# PHONEBOOK\n")
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest), "--phonebook", str(doc), "find", "demo", "--json"],
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    payload = json.loads(r.stdout)
    assert payload["ok"] is True
    assert payload["data"]["matches"][0]["name"] == "demo-api-key"


def test_interconnects_cas_and_ack(tmp_path: Path, monkeypatch):
    db = LocalSqliteInterconnect(tmp_path / "state.db")
    rec1 = GenerationRecord(secret_name="k1", generation=1, key_id="id1")
    assert db.cas_update("k1", 0, rec1) is True
    assert db.cas_update("k1", 0, rec1) is False
    acked = db.ack_host("k1", "mac", 1)
    assert acked.host_acks["mac"] == 1

    sops = SopsInterconnect(tmp_path)
    assert sops.cas_update("k1", 0, rec1) is True
    assert sops.cas_update("k1", 0, rec1) is False
    assert sops.ack_host("k1", "pi5", 1).host_acks["pi5"] == 1

    stored: dict[str, str] = {}

    def fake_run(cmd, input=None, capture_output=True, text=True, timeout=15.0):
        m = MagicMock()
        if cmd[:3] == ["rbw", "get", "--field"]:
            item = cmd[4]
            if item in stored:
                m.returncode, m.stdout = 0, stored[item]
            else:
                m.returncode, m.stdout = 1, ""
        elif cmd[:2] == ["rbw", "remove"]:
            stored.pop(cmd[2], None)
            m.returncode, m.stdout = 0, ""
        elif cmd[:2] == ["rbw", "add"]:
            stored[cmd[-1]] = input or ""
            m.returncode, m.stdout = 0, ""
        return m

    monkeypatch.setattr("secret_rotator.interconnects.vaultwarden.subprocess.run", fake_run)
    vw = VaultwardenInterconnect()
    assert vw.ack_host("k2", "mac", 1).host_acks["mac"] == 1
    assert vw.cas_update("k2", 1, GenerationRecord(secret_name="k2", generation=2)) is True


def test_plan_due_for_host_engine_if_due_and_watchdog(tmp_path: Path):
    old = date.today() - timedelta(days=120)
    fresh = date.today()
    m = Manifest(
        schema_version=2,
        secrets=[
            Secret(
                name="s-safe",
                provider=Provider(kind="local"),
                locations=[Location(host="pi5", format="sops", role="source_of_truth", path="a.yaml", key="k")],
                consumers=[Consumer(kind="rotation_log", log_file="rotation-events.md")],
                rotation=Rotation(cadence_days=90),
                last_rotated=old,
            ),
            Secret(
                name="s-mac-only",
                provider=Provider(kind="local"),
                locations=[Location(host="mac", format="rbw", role="source_of_truth", vault_item="x")],
                consumers=[Consumer(kind="keychain", keychain_service="svc"), Consumer(kind="rotation_log", log_file="rotation-events.md")],
                rotation=Rotation(cadence_days=90),
                last_rotated=old,
            ),
            Secret(
                name="s-broken-ssh",
                provider=Provider(kind="local"),
                locations=[Location(host="pi5", format="sops", role="source_of_truth", path="a.yaml", key="k")],
                consumers=[Consumer(kind="ssh_env", host="u@h", ssh_key=str(tmp_path / "missing_key"), env_path="/e", env_var="V"), Consumer(kind="rotation_log", log_file="rotation-events.md")],
                rotation=Rotation(cadence_days=90),
                last_rotated=old,
            ),
            Secret(
                name="s-current",
                provider=Provider(kind="local"),
                locations=[Location(host="pi5", format="sops", role="source_of_truth", path="a.yaml", key="k")],
                consumers=[Consumer(kind="rotation_log", log_file="rotation-events.md")],
                rotation=Rotation(cadence_days=90),
                last_rotated=fresh,
            ),
        ],
    )
    plan = {p.name: p for p in plan_due_for_host(m, "pi5")}
    assert plan["s-safe"].bucket == "safe"
    assert plan["s-mac-only"].bucket == "defer_by_design"
    assert plan["s-broken-ssh"].bucket == "preflight_broken"
    assert "s-current" not in plan

    mpath = tmp_path / "secrets-manifest.yaml"
    mpath.write_text("schema_version: 2\nsecrets: []\n")
    eng = RotationEngine(m, mpath, tmp_path / ".state", no_git=True)
    st = eng.rotate("s-current", if_due=True)
    assert st.step == "done"

    hb = tmp_path / "runner.heartbeat"
    hb.write_text("2026-12-17T00:00:00Z\n")
    cfg = tmp_path / "runner.toml"
    cfg.write_text(f'heartbeat_path = "{hb}"\n')
    wd = watchdog_check(mpath, config_path=cfg)
    assert wd["ok"] is True
    assert wd["heartbeat_ok"] is True
    assert service_manage("status")["platform"] in {"launchd", "systemd-user"}
