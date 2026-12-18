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


def test_runner_reconcile_only_vault_render_and_service_path(tmp_path: Path, monkeypatch):
    import os
    from secret_rotator.interconnects import GenerationRecord
    from secret_rotator.interconnects.local import LocalSqliteInterconnect
    from secret_rotator.interconnects.sops import SopsInterconnect
    from secret_rotator.runner import _cleanup_vault_env, _render_vault_env, runner_tick

    # 1) runner_tick reconcile_only mode updates local SQLite ack without mutating git
    mpath = tmp_path / "secrets-manifest.yaml"
    mpath.write_text(
        "schema_version: 2\n"
        "secrets:\n"
        "  - name: demo-s\n"
        "    provider: {kind: local}\n"
        "    locations: [{host: pi5, format: sops, role: source_of_truth, path: a.yaml, key: k}]\n"
        "    consumers: [{kind: rotation_log, log_file: rotation-events.md}]\n"
    )
    SopsInterconnect(tmp_path).cas_update(
        "demo-s", 0, GenerationRecord(secret_name="demo-s", generation=3, host_acks={"pi5": 3})
    )
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg-state"))
    hb = tmp_path / "mac.heartbeat"
    cfg = tmp_path / "runner.toml"
    cfg.write_text(
        f'host = "mac"\ncanonical_host = "pi5"\nreconcile_only = true\n'
        f'manifest = "{mpath}"\nheartbeat_path = "{hb}"\n'
    )
    res = runner_tick(None, config_path=cfg)
    assert res["ok"] is True
    assert res["mode"] == "reconcile_only"
    assert res["synced"] == 1
    assert hb.is_file()
    local_rec = LocalSqliteInterconnect().read_meta("demo-s")
    assert local_rec is not None and local_rec.host_acks["mac"] == 3

    # 2) _render_vault_env writes 0600 temp file and _cleanup_vault_env removes it
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "rt"))
    monkeypatch.setattr(
        "secret_rotator.runner.subprocess.run",
        lambda *a, **kw: MagicMock(returncode=0, stdout="rendered-secret-payload\n"),
    )
    files, prev = _render_vault_env({"TEST_RENDERED_PATH": "demo-item"})
    assert len(files) == 1 and files[0].is_file()
    assert (files[0].stat().st_mode & 0o777) == 0o600
    assert os.environ["TEST_RENDERED_PATH"] == str(files[0])
    _cleanup_vault_env(files, prev)
    assert not files[0].exists()
    assert "TEST_RENDERED_PATH" not in os.environ

    # 3) service_manage emits ~/.local/bin in PATH for both Linux systemd and macOS launchd
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setattr("secret_rotator.runner.Path.home", classmethod(lambda cls: fake_home))
    monkeypatch.setattr("secret_rotator.runner.platform.system", lambda: "Linux")
    inst = service_manage("install", config_path=cfg, manifest_path=mpath, calendar_hour=9, calendar_minute=30, activate=False)
    assert inst["platform"] == "systemd-user"
    svc_text = (fake_home / ".config/systemd/user/phonebook-rotator.service").read_text()
    assert f"{fake_home / '.local/bin'}" in svc_text
    assert "OnCalendar=*-*-* 09:30:00" in (fake_home / ".config/systemd/user/phonebook-rotator.timer").read_text()
    assert "OnCalendar=*-*-* 11:00:00" in (fake_home / ".config/systemd/user/phonebook-rotator-watchdog.timer").read_text()

    monkeypatch.setattr("secret_rotator.runner.platform.system", lambda: "Darwin")
    inst_mac = service_manage("install", config_path=cfg, manifest_path=mpath, activate=False)
    assert inst_mac["platform"] == "launchd"
    plist_text = Path(inst_mac["unit_path"]).read_text()
    assert f"{fake_home / '.local/bin'}" in plist_text

    # 4) NOTICE contains no private gitlab.pandaops.dev URL
    notice = (Path(__file__).resolve().parents[1] / "NOTICE").read_text()
    assert "gitlab.pandaops.dev" not in notice


def test_runner_skips_never_rotated_and_local_host_schema_and_linux_gitlab_verifier(tmp_path: Path, monkeypatch):
    import pytest
    from secret_rotator.schema import Consumer, Location, Manifest, Provider, Rotation, Secret
    from secret_rotator.verifiers.gitlab import _resolve_token

    # (a) plan_due_for_host skips last_rotated=None by default, includes when include_never=True
    m = Manifest(
        schema_version=2,
        secrets=[
            Secret(
                name="bootstrap-never",
                provider=Provider(kind="local"),
                locations=[Location(host="mac", format="rbw", role="source_of_truth", vault_item="b")],
                consumers=[Consumer(kind="rotation_log", log_file="rotation-events.md")],
                rotation=Rotation(cadence_days=90),
                last_rotated=None,
            ),
        ],
    )
    assert plan_due_for_host(m, "pi5") == []
    assert [p.name for p in plan_due_for_host(m, "pi5", include_never=True)] == ["bootstrap-never"]

    # (b) PHONEBOOK_LOCAL_HOST=pi5 does not break schema_version=2 validation for host=mac SoT
    monkeypatch.setenv("PHONEBOOK_LOCAL_HOST", "pi5")
    validated = Manifest.model_validate(m.model_dump())
    assert len(validated.secrets) == 1

    # (c) verifiers/gitlab.py raises RuntimeError (not FileNotFoundError) when 'security' is absent
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    monkeypatch.setattr("secret_rotator.verifiers.gitlab.shutil.which", lambda _: None)
    with pytest.raises(RuntimeError, match="unavailable"):
        _resolve_token(None)
