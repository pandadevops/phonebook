# SPDX-License-Identifier: Apache-2.0
"""Universal agentic TUI interoperability: hook adapter, harness integrator, and pull reconciler."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

from leakguard.credential_shapes import detect_credential_shape_hits
from leakguard.redact import redact

_RAW_SECRET_CMD_RE = re.compile(
    r"(?:^|[;&|\s])(?:cat|head|tail|less|more|grep|rg|awk|sed|source|\.)\s+[^\n]*(?:\.env\b|id_ed25519|id_rsa|age\.key|keys\.txt|\.sops\.yaml)",
    re.IGNORECASE,
)
_XTRACE_CMD_RE = re.compile(r"(?:^|[;&|\s])(?:set\s+-x|setopt\s+xtrace|SHELLOPTS=[^\s]*xtrace)\b")
_PHONEBOOK_ENV_RE = re.compile(r"\bphonebook\s+use\s+\S+\s+--\s+(?:env|printenv|set)\b")


def _extract_command_text(payload: dict) -> str:
    """Normalize tool input across Agy, Claude Code, Codex, and OpenCode hook schemas."""
    tool_input = payload.get("tool_input") or payload.get("input") or payload.get("args") or {}
    if isinstance(tool_input, str):
        return tool_input
    if isinstance(tool_input, dict):
        for k in ("command", "CommandLine", "cmd", "script", "path", "Path", "file_path"):
            v = tool_input.get(k)
            if isinstance(v, str) and v:
                return v
    return json.dumps(payload)[:4000]


def _extract_output_text(payload: dict) -> str:
    for k in ("tool_output", "output", "result", "stdout", "content"):
        v = payload.get(k)
        if isinstance(v, str) and v:
            return v
    return ""


def cmd_hook(phase: str) -> int:
    """Universal stdin-JSON lifecycle hook (`pre-tool` or `post-tool`)."""
    raw = sys.stdin.read()
    if not raw.strip():
        print(json.dumps({"decision": "allow"}))
        return 0
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        payload = {"raw": raw}

    if phase == "pre-tool":
        cmd = _extract_command_text(payload)
        if _XTRACE_CMD_RE.search(cmd):
            msg = "blocked by phonebook hook: shell xtrace risks credential exposure"
            print(json.dumps({"decision": "deny", "reason": msg}))
            return 2
        if _PHONEBOOK_ENV_RE.search(cmd):
            msg = "blocked by phonebook hook: `phonebook use <key> -- env` is forbidden; use `phonebook list`"
            print(json.dumps({"decision": "deny", "reason": msg}))
            return 2
        if _RAW_SECRET_CMD_RE.search(cmd):
            msg = "blocked by phonebook hook: direct read of secret-bearing file; use `phonebook find`/`where`/`use`"
            print(json.dumps({"decision": "deny", "reason": msg}))
            return 2
        print(json.dumps({"decision": "allow"}))
        return 0

    if phase == "post-tool":
        out = _extract_output_text(payload)
        hits = detect_credential_shape_hits(out)
        if hits:
            print(json.dumps({
                "decision": "warn",
                "findings": [
                    {"label": lbl, "offset": off, "length": ln}
                    for lbl, off, ln in hits
                ],
            }))
            return 1
        print(json.dumps({"decision": "allow", "findings": []}))
        return 0

    print(f"ERROR: unknown hook phase {phase!r}", file=sys.stderr)
    return 2


def _skill_source_dir() -> Path:
    repo_skills = Path(__file__).resolve().parents[2] / "skills"
    if (repo_skills / "phonebook" / "SKILL.md").is_file():
        return repo_skills
    return Path(__file__).resolve().parent / "skills"


def cmd_integrate(
    target: str = "all",
    *,
    with_hooks: bool = False,
    with_mcp: bool = False,
    dry_run: bool = False,
) -> int:
    """Install/sync phonebook + rotator SKILL.md (and optional hooks/MCP) into agent TUIs."""
    home = Path.home()
    targets_map: dict[str, Path] = {
        "universal": home / ".agents" / "skills",
        "agy": home / ".gemini" / "config" / "skills",
        "claude": home / ".claude" / "skills",
        "opencode": home / ".config" / "opencode" / "skills",
        "codex": home / ".codex" / "skills",
    }
    selected = list(targets_map.keys()) if target == "all" else [target]
    src_root = _skill_source_dir()
    skills_to_sync = []
    for name in ("phonebook", "rotator"):
        cand = src_root / name / "SKILL.md"
        if not cand.is_file():
            # Fallback to sibling rotator skills dir if running from source tree
            alt = Path(__file__).resolve().parents[1] / name / "skills" / name / "SKILL.md"
            if alt.is_file():
                cand = alt
        if cand.is_file():
            skills_to_sync.append((name, cand))

    actions: list[str] = []
    for tname in selected:
        dest_base = targets_map.get(tname)
        if dest_base is None:
            print(f"ERROR: unknown integrate target {tname!r}", file=sys.stderr)
            return 2
        if tname != "universal" and not dest_base.parent.exists():
            continue
        for sname, src_file in skills_to_sync:
            dest_file = dest_base / sname / "SKILL.md"
            if dry_run:
                actions.append(f"[dry-run] sync {src_file} -> {dest_file}")
                continue
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_file, dest_file)
            actions.append(f"synced {sname}/SKILL.md -> {dest_file}")

    if with_mcp:
        mcp_bin = shutil.which("phonebook-mcp") or str(home / ".local" / "bin" / "phonebook-mcp")
        agy_cfg = home / ".gemini" / "config" / "mcp_config.json"
        if agy_cfg.parent.exists() and target in ("all", "agy"):
            if dry_run:
                actions.append(f"[dry-run] register phonebook-mcp in {agy_cfg}")
            else:
                data = json.loads(agy_cfg.read_text()) if agy_cfg.exists() else {}
                data.setdefault("mcpServers", {})["phonebook"] = {
                    "command": mcp_bin,
                    "args": [],
                    "disabled": False,
                }
                agy_cfg.write_text(json.dumps(data, indent=2) + "\n")
                actions.append(f"registered phonebook-mcp in {agy_cfg}")

    for act in actions:
        print(act)
    if not actions:
        print("no matching agent harnesses detected (create ~/.agents/skills or pass --target)")
    return 0


def cmd_reconcile(manifest_path: Path, host: str | None = None, *, dry_run: bool = False) -> int:
    """Pull-reconcile local host generation against Vaultwarden/SOPS metadata."""
    import yaml

    host_slug = host or os.environ.get("PHONEBOOK_LOCAL_HOST") or os.uname().nodename.split(".")[0].lower()
    data = yaml.safe_load(manifest_path.read_text()) or {}
    secrets = data.get("secrets") or []
    try:
        from secret_rotator.interconnects.local import LocalSqliteInterconnect
        from secret_rotator.interconnects.sops import SopsInterconnect
    except ImportError:
        print("reconcile requires secret-rotator installed", file=sys.stderr)
        return 3

    local_store = LocalSqliteInterconnect()
    sops_store = SopsInterconnect(manifest_path.parent)
    synced = 0
    behind = 0
    for s in secrets:
        name = s.get("name", "")
        if not name:
            continue
        remote_rec = sops_store.read_meta(name)
        if remote_rec is None:
            continue
        local_rec = local_store.read_meta(name)
        local_gen = (local_rec.host_acks.get(host_slug, 0) if local_rec else 0)
        if local_gen < remote_rec.generation:
            behind += 1
            if dry_run:
                print(f"[dry-run] {name}: local_gen={local_gen} < sot_gen={remote_rec.generation} (would pull-reconcile on {host_slug})")
            else:
                local_store.ack_host(name, host_slug, remote_rec.generation)
                sops_store.ack_host(name, host_slug, remote_rec.generation)
                synced += 1
                print(f"reconciled {name}: host={host_slug} acked generation={remote_rec.generation}")
    print(f"reconcile summary: host={host_slug} behind={behind} synced={synced} dry_run={dry_run}")
    return 0
