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


def plan_due_for_host(manifest: Manifest, for_host: str) -> list[HostPlanItem]:
    """Partition overdue/never-rotated entries for `for_host`.

    Distinguishes:
      - `safe`: all consumers executable on `for_host`
      - `defer_by_design`: consumer inherently belongs to another OS/host (e.g. macOS Keychain on Linux)
      - `preflight_broken`: consumer should run here, but local prereq is missing (e.g. missing SSH key)
    """
    today = date.today()
    due = manifest.by_status("overdue", today) + manifest.by_status("never", today)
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


def runner_tick(
    manifest_path: Path,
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
    host_slug = for_host or cfg.get("host") or os.environ.get("PHONEBOOK_LOCAL_HOST") or socket.gethostname().split(".")[0].lower()
    canonical_host = cfg.get("canonical_host") or os.environ.get("ROTATOR_CANONICAL_HOST")
    if canonical_host and canonical_host != host_slug:
        return {
            "ok": True,
            "skipped": True,
            "reason": f"not canonical host (current={host_slug}, canonical={canonical_host})",
        }

    repo_root = manifest_path.parent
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

    manifest = load_manifest(manifest_path)
    plan = plan_due_for_host(manifest, host_slug)
    broken = [p for p in plan if p.bucket == "preflight_broken"]
    for b in broken:
        _notify_alert(cfg, f"PREFLIGHT_BROKEN {b.name}: {b.reason}")

    safe_items = [p for p in plan if p.bucket == "safe"]
    state_dir_path = _state_dir_for(manifest_path)
    rotated: list[str] = []
    failed: list[str] = []

    if safe_items and not dry_run:
        engine = RotationEngine(manifest, manifest_path, state_dir_path, dry_run=False, no_git=True)
        for item in safe_items:
            try:
                with secret_lock(state_dir_path, item.name):
                    engine.rotate(item.name, if_due=True)
                rotated.append(item.name)
            except (LockAcquireError, EngineError, Exception):
                failed.append(item.name)
        if rotated:
            batch_paths = [manifest_path]
            pb_doc = repo_root / "docs" / "security" / "PHONEBOOK.md"
            if pb_doc.exists():
                batch_paths.append(pb_doc)
            try:
                commit_credential_docs(repo_root, batch_paths, f"batch-{len(rotated)}", dry_run=False)
            except Exception as exc:  # noqa: BLE001 — rotation already succeeded
                print(f"[secret-rotate] batch credential-doc commit skipped: {exc.__class__.__name__}", file=sys.stderr)

    hb_path = Path(cfg.get("heartbeat_path") or (state_dir("phonebook") / "runner.heartbeat")).expanduser()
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
    manifest_path: Path,
    *,
    config_path: Path | None = None,
    max_heartbeat_hours: float = 24.0,
) -> dict:
    """Check heartbeat freshness and overdue manifest entries."""
    from secret_rotator.cli import load_manifest

    cfg = _load_runner_config(config_path)
    hb_path = Path(cfg.get("heartbeat_path") or (state_dir("phonebook") / "runner.heartbeat")).expanduser()
    hb_age_h: float | None = None
    hb_ok = False
    if hb_path.is_file():
        hb_age_h = round((time.time() - hb_path.stat().st_mtime) / 3600.0, 2)
        hb_ok = hb_age_h <= max_heartbeat_hours

    manifest = load_manifest(manifest_path)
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


def service_manage(action: str, *, config_path: Path | None = None, interval_sec: int = 3600) -> dict:
    """Install, inspect, or uninstall native launchd (macOS) or systemd --user (Linux/WSL2) service."""
    sys_name = platform.system().lower()
    rot_bin = shutil.which("secret-rotate") or sys.executable
    cfg_arg = f"--config {config_path}" if config_path else ""

    if sys_name == "darwin":
        plist_dir = Path.home() / "Library" / "LaunchAgents"
        plist_path = plist_dir / "dev.phonebook.rotator-runner.plist"
        if action == "status":
            return {"platform": "launchd", "unit_path": str(plist_path), "installed": plist_path.is_file()}
        if action == "uninstall":
            if plist_path.is_file():
                subprocess.run(["launchctl", "unload", str(plist_path)], capture_output=True)
                plist_path.unlink()
            return {"platform": "launchd", "action": "uninstalled", "unit_path": str(plist_path)}
        if action == "install":
            plist_dir.mkdir(parents=True, exist_ok=True)
            args = [rot_bin, "runner", "tick"] + (["--config", str(config_path)] if config_path else [])
            args_xml = "\n".join(f"      <string>{a}</string>" for a in args)
            plist_path.write_text(
                f'<?xml version="1.0" encoding="UTF-8"?>\n'
                f'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                f'<plist version="1.0"><dict>\n'
                f'  <key>Label</key><string>dev.phonebook.rotator-runner</string>\n'
                f'  <key>ProgramArguments</key><array>\n{args_xml}\n  </array>\n'
                f'  <key>StartInterval</key><integer>{interval_sec}</integer>\n'
                f'  <key>RunAtLoad</key><false/>\n'
                f'</dict></plist>\n'
            )
            return {"platform": "launchd", "action": "installed", "unit_path": str(plist_path), "wsl": False}

    # Linux / WSL2 systemd --user
    unit_dir = Path.home() / ".config" / "systemd" / "user"
    svc_path = unit_dir / "phonebook-rotator.service"
    timer_path = unit_dir / "phonebook-rotator.timer"
    if action == "status":
        return {"platform": "systemd-user", "unit_path": str(timer_path), "installed": timer_path.is_file(), "wsl": is_wsl()}
    if action == "uninstall":
        for p in (timer_path, svc_path):
            if p.is_file():
                p.unlink()
        return {"platform": "systemd-user", "action": "uninstalled", "unit_path": str(timer_path)}
    if action == "install":
        unit_dir.mkdir(parents=True, exist_ok=True)
        svc_path.write_text(
            f"[Unit]\nDescription=Phonebook Secret-Rotator Tick\n\n"
            f"[Service]\nType=oneshot\nExecStart={rot_bin} runner tick {cfg_arg}\n"
        )
        timer_path.write_text(
            f"[Unit]\nDescription=Phonebook Secret-Rotator Timer\n\n"
            f"[Timer]\nOnUnitActiveSec={interval_sec}s\nPersistent=true\n\n"
            f"[Install]\nWantedBy=timers.target\n"
        )
        return {"platform": "systemd-user", "action": "installed", "unit_path": str(timer_path), "wsl": is_wsl()}

    raise ValueError(f"Unknown service action: {action!r}")
