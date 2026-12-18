#!/usr/bin/env python3
"""PHONEBOOK M-phase baseline parser (PAN-540 step 1).

Reads git-ignored Claude Code session transcripts under
``~/.claude/projects/*/*.jsonl`` and computes the frozen pre-build baseline
the DMAIC plan requires (spec section 2). Its primary job is the SCOPE GATE:
decide C2a (infra-manager + speak-friend) vs C1 (infra-manager only).

Read-only. Value-free output: matched command bodies are NEVER emitted;
only counts, the regex id that matched, per-project buckets, and a
token-cost estimate. Any incidental string that reaches output is run
through ``redact()`` first.

stdlib only. No network.
"""
from __future__ import annotations

import json
import re
import statistics
import sys
from collections import Counter
from pathlib import Path

PROJECTS_DIR = Path.home() / ".claude" / "projects"

# spec section 2: bash commands that remotely extract a credential from .env
PAT_ENV = re.compile(r"ssh\b.*\bawk\b.*\.env", re.IGNORECASE)
PAT_KEY = re.compile(r"ssh\b.*\bawk\b.*(TOKEN|CHAT_ID|API_KEY)", re.IGNORECASE)

# value-shape redaction (defense-in-depth; output should not carry raw cmds)
_REDACT = [
    re.compile(r"sk-ant-[A-Za-z0-9_-]+"),
    re.compile(r"glpat-[A-Za-z0-9_-]+"),
    re.compile(r"glrt-[A-Za-z0-9_.-]+"),
    re.compile(r"eyJ[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+\.[A-Za-z0-9_=-]+"),
    re.compile(r"\b[A-Fa-f0-9]{32,}\b"),
    re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b"),
]

# canonical project roots (longest-prefix match strips worktree suffixes)
PROJECT_ROOTS = [
    "infra-manager", "agent_response", "speak-friend", "wa-agent",
    "n8n-agent", "location-parser", "audio-transcriber", "cultura-platform",
    "session-optimizer", "ponetepilas", "claude-shiplog", "claude-config",
]
V0_PROJECTS = {"infra-manager", "speak-friend"}
GATE_THRESHOLD = 0.40  # >= keeps C2a; below falls back to C1


def redact(s: str) -> str:
    for rx in _REDACT:
        s = rx.sub("<REDACTED>", s)
    return s


def normalize_project(cwd: str) -> str:
    """Map a session cwd to a canonical project name.

    ``/home/user/agent_response-fix-ingestion-change`` -> ``agent_response``
    ``/home/user/infra-manager-feat-phonebook``        -> ``infra-manager``
    ``/home/user/.claude`` (or under)                  -> ``claude-config``
    """
    if not cwd:
        return "unknown"
    home_prefix = str(Path.home()).rstrip("/") + "/"
    p = cwd.replace(home_prefix, "", 1).strip("/")
    if p.startswith(".claude") or p == "":
        return "claude-config"
    seg = p.split("/", 1)[0]
    for root in PROJECT_ROOTS:
        if seg == root or seg.startswith(root + "-") or seg.startswith(root + "_"):
            return root
    # fallback: strip trailing -<suffix> tokens conservatively (keep first 2)
    return seg


def iter_events(jsonl: Path):
    try:
        with jsonl.open("r", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
    except OSError:
        return


def bash_commands(ev: dict):
    """Yield Bash tool_use command strings from an assistant event."""
    if ev.get("type") != "assistant":
        return
    msg = ev.get("message") or {}
    content = msg.get("content")
    if not isinstance(content, list):
        return
    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "tool_use" and block.get("name") == "Bash":
            cmd = (block.get("input") or {}).get("command")
            if isinstance(cmd, str):
                yield cmd


def subagent_dispatches(ev: dict):
    """Yield Task/Agent tool_use prompt strings from an assistant event."""
    if ev.get("type") != "assistant":
        return
    msg = ev.get("message") or {}
    content = msg.get("content")
    if not isinstance(content, list):
        return
    for block in content:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "tool_use" and block.get("name") in ("Task", "Agent"):
            inp = block.get("input") or {}
            prompt = inp.get("prompt") or inp.get("description") or ""
            if isinstance(prompt, str):
                yield prompt


def msg_tokens(ev: dict) -> int:
    """Approx token cost of an assistant turn (output + cache-creation)."""
    if ev.get("type") != "assistant":
        return 0
    u = (ev.get("message") or {}).get("usage") or {}
    return int(u.get("output_tokens", 0) or 0) + int(
        u.get("cache_creation_input_tokens", 0) or 0
    )


def matched(cmd: str):
    if PAT_ENV.search(cmd):
        return "ssh-awk-env"
    if PAT_KEY.search(cmd):
        return "ssh-awk-key"
    return None


def run(projects_dir: Path = PROJECTS_DIR) -> dict:
    files = sorted(projects_dir.glob("*/*.jsonl"))
    n_files = 0
    n_events = 0
    incidents = 0
    by_project: Counter = Counter()
    by_regex: Counter = Counter()
    incident_tokens: list[int] = []
    subagent_first_action = 0

    for jf in files:
        n_files += 1
        prev_assistant_tokens = 0
        for ev in iter_events(jf):
            n_events += 1
            proj = normalize_project(ev.get("cwd", ""))
            ev_tokens = msg_tokens(ev)
            hit_this_event = False
            for cmd in bash_commands(ev):
                tag = matched(cmd)
                if tag:
                    incidents += 1
                    by_project[proj] += 1
                    by_regex[tag] += 1
                    incident_tokens.append(ev_tokens)
                    hit_this_event = True
            for prompt in subagent_dispatches(ev):
                if matched(prompt):
                    subagent_first_action += 1
            if not hit_this_event and ev_tokens:
                prev_assistant_tokens = ev_tokens

    v0_hits = sum(c for p, c in by_project.items() if p in V0_PROJECTS)
    ratio = (v0_hits / incidents) if incidents else 0.0
    verdict = "C2a CONFIRMED" if ratio >= GATE_THRESHOLD else "FALL BACK TO C1"

    return {
        "files_scanned": n_files,
        "events_scanned": n_events,
        "m1_ssh_awk_invocations": incidents,
        "m1_by_regex": dict(by_regex),
        "m2_subagent_first_action": subagent_first_action,
        "m3_median_tokens_per_incident": (
            int(statistics.median(incident_tokens)) if incident_tokens else 0
        ),
        "m4_by_project": dict(by_project.most_common()),
        "gate_v0_hits": v0_hits,
        "gate_total": incidents,
        "gate_ratio_pct": round(ratio * 100, 1),
        "gate_threshold_pct": int(GATE_THRESHOLD * 100),
        "gate_verdict": verdict,
    }


def main() -> int:
    res = run()
    print(redact(json.dumps(res, indent=2)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
