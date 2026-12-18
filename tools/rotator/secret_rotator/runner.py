# SPDX-License-Identifier: Apache-2.0
"""Unattended runner, host-affinity planner, capture helper, watchdog, and OS service manager."""
from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Optional

from phonebook._platform import is_wsl, runtime_dir, state_dir
from secret_rotator.providers import AUTO_CAPABLE_PROVIDER_KINDS, MANUAL_PROVIDER_KINDS
from secret_rotator.schema import Manifest, Secret
from secret_rotator.verifiers import get_verifier


@dataclass
class HostPlanItem:
    name: str
    bucket: str  # safe | defer_by_design | preflight_broken | manual | unsupported
    reason: str
    blocking_host: str | None = None


def _is_macos_host(host: str) -> bool:
    return host.lower() in {"mac", "macos", "darwin", "workstation"}


def plan_due_for_host(
    manifest: Manifest,
    for_host: str,
    *,
    include_never: bool = False,
) -> list[HostPlanItem]:
    """Partition overdue (and optionally never-rotated) entries for `for_host`.

    Distinguishes:
      - `safe`: all consumers executable on `for_host`
      - `defer_by_design`: consumer inherently belongs to another OS/host (e.g. macOS Keychain on Linux)
      - `preflight_broken`: consumer should run here, but local prereq is missing (e.g. missing SSH key)
    """
    today = date.today()
    due = manifest.by_status("overdue", today) + (
        manifest.by_status("never", today) if include_never else []
    )
    items: list[HostPlanItem] = []

    for s in due:
        kind = s.provider.kind
        if kind in MANUAL_PROVIDER_KINDS:
            items.append(HostPlanItem(s.name, "manual", f"provider={kind} requires operator capture"))
            continue
        if kind not in AUTO_CAPABLE_PROVIDER_KINDS:
            items.append(HostPlanItem(s.name, "unsupported", f"provider={kind} not auto-capable"))
            continue

        bucket = "safe"
        reason = "all consumers runnable"
        blocking: str | None = None
        for c in s.consumers:
            if c.kind == "omada_password":
                bucket, reason = "manual", "omada_password consumer is operator-gated"
                break
            if c.kind == "ssh_docker_login":
                bucket, reason = "manual", "ssh_docker_login consumer is operator-gated"
                break
            if c.kind == "keychain" and not _is_macos_host(for_host):
                bucket, reason, blocking = "defer_by_design", "macOS Keychain consumer", "mac"
                break
            if c.kind == "file" and c.env_path and c.env_path.startswith("/Users/") and not _is_macos_host(for_host):
                bucket, reason, blocking = "defer_by_design", f"Mac-local file {c.env_path}", "mac"
                break
            if c.ssh_key:
                key_path = Path(os.path.expanduser(c.ssh_key))
                if not key_path.exists():
                    bucket, reason = "preflight_broken", f"missing SSH key {c.ssh_key}"
                    break
        items.append(HostPlanItem(s.name, bucket, reason, blocking))
    return items


def capture_secret(name: str, *, terminal: bool = False) -> int:
    """Interactive value-free secret capture into Vaultwarden (`rbw add` via stdin)."""
    if not shutil.which("rbw"):
        print("ERROR: rbw binary not on PATH", file=sys.stderr)
        return 3
    unlocked = subprocess.run(["rbw", "unlocked"], capture_output=True, text=True, timeout=5)
    if unlocked.returncode != 0:
        print("ERROR: Vaultwarden agent is locked — run `rbw unlock` first", file=sys.stderr)
        return 3

    use_tty = terminal or not sys.stdin.isatty() or bool(os.environ.get("SSH_TTY"))
    if sys.stdin.isatty():
        import getpass

        prompt = f"Enter secret for '{name}' ({'terminal' if use_tty else 'hidden'}): "
        val = getpass.getpass(prompt)
    else:
        val = sys.stdin.read().rstrip("\r\n")

    if not val:
        print("ERROR: empty secret input — aborted", file=sys.stderr)
        return 2

    add = subprocess.run(
        ["rbw", "add", "--password-stdin", "--no-edit", name],
        input=val + "\n",
        capture_output=True,
        text=True,
        timeout=30,
    )
    if add.returncode != 0:
        print(f"ERROR: rbw add failed (exit {add.returncode})", file=sys.stderr)
        return 3

    lst = subprocess.run(["rbw", "list", "--fields", "id,name"], capture_output=True, text=True, timeout=15)
    matches = [line.split("\t")[0] for line in lst.stdout.splitlines() if "\t" in line and line.split("\t", 1)[1] == name]
    if len(matches) != 1:
        print(f"WARN: vault has {len(matches)} entries named '{name}' — inspect UUIDs with `rbw list --fields id,name`", file=sys.stderr)
    subprocess.run(["rbw", "sync"], capture_output=True, text=True, timeout=30)
    print(f"captured '{name}' into Vaultwarden (entries={len(matches)})")
    return 0


def verify_secrets(
    manifest: Manifest,
    name: str | None = None,
    *,
    repo_root: Path | None = None,
) -> list[dict]:
    """Run read-only verifiers for `name` (or all secrets with non-noop verifiers)."""
    from secret_rotator.consumers import get_consumer

    targets: list[Secret]
    if name:
        sec = manifest.by_name(name)
        if sec is None:
            raise KeyError(name)
        targets = [sec]
    else:
        targets = manifest.secrets

    results: list[dict] = []
    for s in targets:
        for c in s.consumers:
            if not c.verify or c.verify.kind == "noop":
                continue
            current_val: str | None = None
            try:
                cons = get_consumer(c.kind)
                if hasattr(cons, "read_current"):
                    try:
                        current_val = cons.read_current(c, repo_root=repo_root)
                    except TypeError:
                        current_val = cons.read_current(c)
            except Exception:
                current_val = None
            verifier = get_verifier(c.verify.kind)
            status, err = verifier.check(c.verify, new_value=current_val)
            results.append({
                "secret": s.name,
                "consumer": c.kind,
                "verifier": c.verify.kind,
                "status": status,
                "error": err,
            })
    return results


def _load_runner_config(config_path: Path | None) -> dict:
    if config_path and config_path.is_file():
        import tomllib

        return tomllib.loads(config_path.read_text())
    return {}


def _notify_alert(cfg: dict, message: str) -> None:
    cmd = cfg.get("notify_command")
    if isinstance(cmd, list) and cmd:
        try:
            subprocess.run([*cmd, message], capture_output=True, text=True, timeout=15, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"[secret-rotate] notify_command failed: {exc.__class__.__name__}", file=sys.stderr)


def _resolve_tick_manifest(manifest_path: Path | None, cfg: dict) -> Path:
    from secret_rotator.cli import _resolve_manifest

    if manifest_path is not None:
        return Path(manifest_path)
    cfg_manifest = cfg.get("manifest")
    if cfg_manifest:
        return Path(str(cfg_manifest)).expanduser()
    return _resolve_manifest(None)


def _render_vault_env(vault_render_env: dict[str, str]) -> tuple[list[Path], dict[str, str | None]]:
    """Render Vaultwarden items into 0600 tmpfs files and export env vars."""
    rt = runtime_dir("rotator")
    created_files: list[Path] = []
    prev_env: dict[str, str | None] = {}
    for env_var, item_name in vault_render_env.items():
        res = subprocess.run(
            ["rbw", "get", str(item_name)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if res.returncode != 0 or not res.stdout.strip():
            raise RuntimeError(f"rbw get failed for {env_var} ({item_name}): rc={res.returncode}")
        fpath = rt / f"{str(env_var).lower()}.secret"
        fpath.write_text(res.stdout)
        os.chmod(fpath, 0o600)
        created_files.append(fpath)
        prev_env[str(env_var)] = os.environ.get(str(env_var))
        os.environ[str(env_var)] = str(fpath)
    return created_files, prev_env


def _cleanup_vault_env(created_files: list[Path], prev_env: dict[str, str | None]) -> None:
    for env_var, old_val in prev_env.items():
        if old_val is None:
            os.environ.pop(env_var, None)
        else:
            os.environ[env_var] = old_val
    for fpath in created_files:
        try:
            if fpath.is_file():
                size = fpath.stat().st_size
                if size > 0:
                    fpath.write_bytes(b"\x00" * size)
                fpath.unlink()
        except OSError as exc:
            print(f"[secret-rotate] tmpfs cleanup warning for {fpath}: {exc.__class__.__name__}", file=sys.stderr)


def runner_tick(
    manifest_path: Path | None = None,
    *,
    config_path: Path | None = None,
    for_host: str | None = None,
    dry_run: bool = False,
) -> dict:
    """Native Python unattended runner tick (replaces legacy bash runner wrappers)."""
    from secret_rotator.cli import _state_dir_for, load_manifest
    from secret_rotator.engine import EngineError, RotationEngine
    from secret_rotator.gitflow import commit_credential_docs
    from secret_rotator.state import LockAcquireError, secret_lock

    cfg = _load_runner_config(config_path)
    resolved_manifest = _resolve_tick_manifest(manifest_path, cfg)
    host_slug = for_host or cfg.get("host") or os.environ.get("PHONEBOOK_LOCAL_HOST") or socket.gethostname().split(".")[0].lower()
    canonical_host = cfg.get("canonical_host") or os.environ.get("ROTATOR_CANONICAL_HOST")
    reconcile_only = bool(cfg.get("reconcile_only", False)) or (
        bool(canonical_host and canonical_host != host_slug) and bool(cfg.get("reconcile_on_non_canonical", False))
    )
    if canonical_host and canonical_host != host_slug and not reconcile_only:
        return {
            "ok": True,
            "skipped": True,
            "reason": f"not canonical host (current={host_slug}, canonical={canonical_host})",
        }

    repo_root = resolved_manifest.parent
    if not dry_run and (repo_root / ".git").exists():
        st = subprocess.run(["git", "-C", str(repo_root), "status", "--porcelain"], capture_output=True, text=True, timeout=15)
        if st.stdout.strip():
            msg = f"runner skipped: dirty git tree at {repo_root}"
            _notify_alert(cfg, msg)
            return {"ok": False, "skipped": True, "reason": msg}
        pull = subprocess.run(["git", "-C", str(repo_root), "pull", "--ff-only"], capture_output=True, text=True, timeout=60)
        if pull.returncode != 0:
            msg = f"runner skipped: git pull --ff-only failed at {repo_root}"
            _notify_alert(cfg, msg)
            return {"ok": False, "skipped": True, "reason": msg}

    hb_path = Path(cfg.get("heartbeat_path") or (state_dir("phonebook") / "runner.heartbeat")).expanduser()

    if reconcile_only:
        from secret_rotator.interconnects.local import LocalSqliteInterconnect
        from secret_rotator.interconnects.sops import SopsInterconnect

        manifest = load_manifest(resolved_manifest)
        local_store = LocalSqliteInterconnect()
        sops_store = SopsInterconnect(repo_root)
        synced = 0
        for s in manifest.secrets:
            remote_rec = sops_store.read_meta(s.name)
            if remote_rec is None:
                continue
            local_rec = local_store.read_meta(s.name)
            local_gen = local_rec.host_acks.get(host_slug, 0) if local_rec else 0
            if local_gen < remote_rec.generation:
                if not dry_run:
                    local_store.ack_host(s.name, host_slug, remote_rec.generation)
                synced += 1
        if not dry_run:
            hb_path.parent.mkdir(parents=True, exist_ok=True)
            hb_path.write_text(datetime.now(timezone.utc).isoformat() + "\n")
        return {
            "ok": True,
            "mode": "reconcile_only",
            "host": host_slug,
            "dry_run": dry_run,
            "synced": synced,
        }

    if not dry_run and cfg.get("require_rbw_unlocked"):
        chk = subprocess.run(["rbw", "unlocked"], capture_output=True, text=True, timeout=15, check=False)
        if chk.returncode != 0:
            msg = f"runner skipped on {host_slug}: rbw vault locked"
            _notify_alert(cfg, msg)
            return {"ok": False, "skipped": True, "reason": msg}

    manifest = load_manifest(resolved_manifest)
    plan = plan_due_for_host(manifest, host_slug)
    broken = [p for p in plan if p.bucket == "preflight_broken"]
    for b in broken:
        _notify_alert(cfg, f"PREFLIGHT_BROKEN {b.name}: {b.reason}")

    safe_items = [p for p in plan if p.bucket == "safe"]
    state_dir_path = _state_dir_for(resolved_manifest)
    rotated: list[str] = []
    failed: list[str] = []

    if safe_items and not dry_run:
        vault_render_cfg = cfg.get("vault_render_env") or {}
        created_files: list[Path] = []
        prev_env: dict[str, str | None] = {}
        try:
            if isinstance(vault_render_cfg, dict) and vault_render_cfg:
                created_files, prev_env = _render_vault_env(vault_render_cfg)
            engine = RotationEngine(manifest, resolved_manifest, state_dir_path, dry_run=False, no_git=True)
            for item in safe_items:
                try:
                    with secret_lock(state_dir_path, item.name):
                        engine.rotate(item.name, if_due=True)
                    rotated.append(item.name)
                except (LockAcquireError, EngineError, Exception):
                    failed.append(item.name)
            if rotated:
                batch_paths: list[Path] = [resolved_manifest]
                pb_doc = repo_root / "docs" / "security" / "PHONEBOOK.md"
                if pb_doc.exists():
                    batch_paths.append(pb_doc)
                ev_doc = repo_root / "docs" / "security" / "rotation-events.md"
                if ev_doc.exists():
                    batch_paths.append(ev_doc)
                for rname in rotated:
                    ledger_file = repo_root / ".rotator" / "ledger" / f"{rname.replace('/', '_')}.json"
                    if ledger_file.exists():
                        batch_paths.append(ledger_file)
                    sec_obj = manifest.by_name(rname)
                    if sec_obj:
                        for c in sec_obj.consumers:
                            if c.kind == "sops" and c.sops_path:
                                sp = Path(c.sops_path)
                                abs_sp = sp if sp.is_absolute() else repo_root / sp
                                if abs_sp.exists():
                                    batch_paths.append(abs_sp)
                try:
                    commit_credential_docs(repo_root, batch_paths, f"batch-{len(rotated)}", dry_run=False)
                except Exception as exc:  # noqa: BLE001 — rotation already succeeded
                    print(f"[secret-rotate] batch credential-doc commit skipped: {exc.__class__.__name__}", file=sys.stderr)
        finally:
            if created_files or prev_env:
                _cleanup_vault_env(created_files, prev_env)

    if not dry_run and not broken and not failed:
        hb_path.parent.mkdir(parents=True, exist_ok=True)
        hb_path.write_text(datetime.now(timezone.utc).isoformat() + "\n")

    return {
        "ok": len(failed) == 0 and len(broken) == 0,
        "host": host_slug,
        "dry_run": dry_run,
        "safe": [p.name for p in safe_items],
        "deferred": [{"name": p.name, "reason": p.reason, "blocking_host": p.blocking_host} for p in plan if p.bucket == "defer_by_design"],
        "broken": [{"name": p.name, "reason": p.reason} for p in broken],
        "rotated": rotated,
        "failed": failed,
    }


def watchdog_check(
    manifest_path: Path | None = None,
    *,
    config_path: Path | None = None,
    max_heartbeat_hours: float = 24.0,
) -> dict:
    """Check heartbeat freshness and overdue manifest entries."""
    from secret_rotator.cli import load_manifest

    cfg = _load_runner_config(config_path)
    resolved_manifest = _resolve_tick_manifest(manifest_path, cfg)
    hb_path = Path(cfg.get("heartbeat_path") or (state_dir("phonebook") / "runner.heartbeat")).expanduser()
    hb_age_h: float | None = None
    hb_ok = False
    if hb_path.is_file():
        hb_age_h = round((time.time() - hb_path.stat().st_mtime) / 3600.0, 2)
        hb_ok = hb_age_h <= max_heartbeat_hours

    manifest = load_manifest(resolved_manifest)
    overdue = [s.name for s in manifest.by_status("overdue")]
    ok = hb_ok and len(overdue) == 0
    return {
        "ok": ok,
        "heartbeat_path": str(hb_path),
        "heartbeat_age_hours": hb_age_h,
        "heartbeat_ok": hb_ok,
        "overdue_count": len(overdue),
        "overdue": overdue,
    }


def service_manage(
    action: str,
    *,
    config_path: Path | None = None,
    manifest_path: Path | None = None,
    interval_sec: int = 3600,
    calendar_hour: int | None = None,
    calendar_minute: int = 0,
    watchdog_hour: int = 11,
    activate: bool = False,
) -> dict:
    """Install, inspect, or uninstall native launchd (macOS) or systemd --user (Linux/WSL2) service."""
    sys_name = platform.system().lower()
    rot_bin = shutil.which("secret-rotate") or sys.executable
    home = Path.home()
    local_bin = str(home / ".local" / "bin")
    cli_args: list[str] = []
    if manifest_path is not None:
        cli_args.extend(["--manifest", str(manifest_path)])
    if config_path is not None:
        cli_args.extend(["--config", str(config_path)])
    arg_str = " ".join(cli_args)

    if sys_name == "darwin":
        plist_dir = home / "Library" / "LaunchAgents"
        plist_path = plist_dir / "dev.phonebook.rotator-runner.plist"
        log_path = home / "Library" / "Logs" / "phonebook-rotator.log"
        if action == "status":
            return {"platform": "launchd", "unit_path": str(plist_path), "installed": plist_path.is_file()}
        if action == "uninstall":
            if plist_path.is_file():
                subprocess.run(["launchctl", "unload", str(plist_path)], capture_output=True)
                plist_path.unlink()
            return {"platform": "launchd", "action": "uninstalled", "unit_path": str(plist_path)}
        if action == "install":
            plist_dir.mkdir(parents=True, exist_ok=True)
            log_path.parent.mkdir(parents=True, exist_ok=True)
            args = [rot_bin, "runner", "tick", *cli_args]
            args_xml = "\n".join(f"      <string>{a}</string>" for a in args)
            if calendar_hour is not None:
                schedule_xml = (
                    f"  <key>StartCalendarInterval</key><dict>\n"
                    f"    <key>Hour</key><integer>{calendar_hour}</integer>\n"
                    f"    <key>Minute</key><integer>{calendar_minute}</integer>\n"
                    f"  </dict>\n"
                )
            else:
                schedule_xml = f"  <key>StartInterval</key><integer>{interval_sec}</integer>\n"
            path_env = f"/opt/homebrew/bin:{local_bin}:/usr/local/bin:/usr/bin:/bin"
            plist_path.write_text(
                f'<?xml version="1.0" encoding="UTF-8"?>\n'
                f'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                f'<plist version="1.0"><dict>\n'
                f'  <key>Label</key><string>dev.phonebook.rotator-runner</string>\n'
                f'  <key>ProgramArguments</key><array>\n{args_xml}\n  </array>\n'
                f'  <key>EnvironmentVariables</key><dict>\n'
                f'    <key>HOME</key><string>{home}</string>\n'
                f'    <key>PATH</key><string>{path_env}</string>\n'
                f'  </dict>\n'
                f'{schedule_xml}'
                f'  <key>RunAtLoad</key><false/>\n'
                f'  <key>StandardOutPath</key><string>{log_path}</string>\n'
                f'  <key>StandardErrorPath</key><string>{log_path}</string>\n'
                f'</dict></plist>\n'
            )
            if activate and shutil.which("launchctl"):
                subprocess.run(["launchctl", "unload", str(plist_path)], capture_output=True)
                load_res = subprocess.run(["launchctl", "load", "-w", str(plist_path)], capture_output=True, text=True)
                if load_res.returncode != 0:
                    print(f"[secret-rotate] launchctl load warning: {load_res.stderr.strip()}", file=sys.stderr)
            return {"platform": "launchd", "action": "installed", "unit_path": str(plist_path), "wsl": False}

    # Linux / WSL2 systemd --user
    unit_dir = home / ".config" / "systemd" / "user"
    svc_path = unit_dir / "phonebook-rotator.service"
    timer_path = unit_dir / "phonebook-rotator.timer"
    wd_svc_path = unit_dir / "phonebook-rotator-watchdog.service"
    wd_timer_path = unit_dir / "phonebook-rotator-watchdog.timer"
    if action == "status":
        return {
            "platform": "systemd-user",
            "unit_path": str(timer_path),
            "watchdog_unit_path": str(wd_timer_path),
            "installed": timer_path.is_file(),
            "wsl": is_wsl(),
        }
    if action == "uninstall":
        if activate and shutil.which("systemctl"):
            subprocess.run(
                ["systemctl", "--user", "disable", "--now", "phonebook-rotator.timer", "phonebook-rotator-watchdog.timer"],
                capture_output=True,
                text=True,
            )
        for p in (timer_path, svc_path, wd_timer_path, wd_svc_path):
            if p.is_file():
                p.unlink()
        return {"platform": "systemd-user", "action": "uninstalled", "unit_path": str(timer_path)}
    if action == "install":
        unit_dir.mkdir(parents=True, exist_ok=True)
        uid = os.getuid()
        rt_dir = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}"
        dbus_addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS") or f"unix:path={rt_dir}/bus"
        path_env = f"{local_bin}:/usr/local/bin:/usr/bin:/bin"
        tick_cmd = f"{rot_bin} runner tick" + (f" {arg_str}" if arg_str else "")
        wd_cmd = f"{rot_bin} watchdog" + (f" {arg_str}" if arg_str else "")
        svc_path.write_text(
            f"[Unit]\nDescription=Phonebook Secret-Rotator Tick\n\n"
            f"[Service]\nType=oneshot\n"
            f'Environment="PATH={path_env}"\n'
            f'Environment="XDG_RUNTIME_DIR={rt_dir}"\n'
            f'Environment="DBUS_SESSION_BUS_ADDRESS={dbus_addr}"\n'
            f"ExecStart={tick_cmd}\n"
        )
        timer_spec = (
            f"OnCalendar=*-*-* {calendar_hour:02d}:{calendar_minute:02d}:00"
            if calendar_hour is not None
            else f"OnUnitActiveSec={interval_sec}s"
        )
        timer_path.write_text(
            f"[Unit]\nDescription=Phonebook Secret-Rotator Timer\n\n"
            f"[Timer]\n{timer_spec}\nPersistent=true\n\n"
            f"[Install]\nWantedBy=timers.target\n"
        )
        wd_svc_path.write_text(
            f"[Unit]\nDescription=Phonebook Secret-Rotator Watchdog\n\n"
            f"[Service]\nType=oneshot\n"
            f'Environment="PATH={path_env}"\n'
            f"ExecStart={wd_cmd}\n"
        )
        wd_timer_path.write_text(
            f"[Unit]\nDescription=Phonebook Secret-Rotator Watchdog Timer\n\n"
            f"[Timer]\nOnCalendar=*-*-* {watchdog_hour:02d}:00:00\nPersistent=true\n\n"
            f"[Install]\nWantedBy=timers.target\n"
        )
        if activate and shutil.which("systemctl"):
            dr = subprocess.run(["systemctl", "--user", "daemon-reload"], capture_output=True, text=True)
            en = subprocess.run(
                ["systemctl", "--user", "enable", "--now", "phonebook-rotator.timer", "phonebook-rotator-watchdog.timer"],
                capture_output=True,
                text=True,
            )
            if dr.returncode != 0 or en.returncode != 0:
                print(
                    f"[secret-rotate] systemctl warning: {(dr.stderr + en.stderr).strip()}",
                    file=sys.stderr,
                )
        return {
            "platform": "systemd-user",
            "action": "installed",
            "unit_path": str(timer_path),
            "watchdog_unit_path": str(wd_timer_path),
            "wsl": is_wsl(),
        }

    raise ValueError(f"Unknown service action: {action!r}")
