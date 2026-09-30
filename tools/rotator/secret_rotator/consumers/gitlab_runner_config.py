"""gitlab_runner_config consumer — write a runner auth token into config.toml.

GitLab Runner config.toml has [[runners]] sections; we locate the right
section and replace its `token = "..."` value in-place. Multi-runner files
keep their other sections intact.

Match selector (one of):
  consumer.gitlab_runner_description  match by `name = "<desc>"` line (preferred
                                      for re-register provider — finding #4 —
                                      because the runner ID changes per rotation)
  consumer.gitlab_runner_id           match by `id = <n>` line (legacy; stale
                                      after first re-register rotation)
  Both set → description wins (id is treated as legacy)

Schema fields:
  consumer.host                       ssh target ("user@host")
  consumer.ssh_key                    optional private-key path
  consumer.env_path                   path to config.toml on remote
  consumer.gitlab_runner_id           int — legacy id match
  consumer.gitlab_runner_description  str — name match (finding #4 follow-up)
  consumer.restart                    list of remote shell commands (default:
                                      ["sudo systemctl restart gitlab-runner"] or
                                      ["docker restart gitlab-runner"] depending
                                      on deploy method — set per-host)

Failure modes:
- ssh exit != 0 → RuntimeError
- selector not found in config → RuntimeError
- ambiguous match (description matches multiple [[runners]] blocks) → RuntimeError
- empty value → ValueError
"""
from __future__ import annotations

import logging
import os
import shlex
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.gitlab_runner_config")

REMOTE_SHIM = r"""
import sys, pathlib, re, os
tok = sys.stdin.read().strip()
if not tok:
    sys.stderr.write("ERR: empty token from stdin\n"); sys.exit(2)
p = pathlib.Path(os.environ["CFG_PATH"])
rid_env = os.environ.get("RUNNER_ID", "")
rdesc = os.environ.get("RUNNER_DESC", "")
# Selector precedence: description wins (re-register changes id every rotation).
mode = "desc" if rdesc else "id"
if mode == "id":
    rid = int(rid_env)
src = p.read_text()
# Split into [[runners]] sections, preserving the preamble.
parts = re.split(r"(?m)^(\[\[runners\]\])\s*$", src)
# parts: [preamble, "[[runners]]", body1, "[[runners]]", body2, ...]
out = [parts[0]]
matches = 0
i = 1
while i < len(parts):
    header = parts[i]
    body = parts[i+1] if i+1 < len(parts) else ""
    if mode == "desc":
        m = re.search(r'^\s*name\s*=\s*"([^"]*)"\s*$', body, flags=re.MULTILINE)
        hit = (m is not None and m.group(1) == rdesc)
    else:
        m = re.search(r"^\s*id\s*=\s*(\d+)\s*$", body, flags=re.MULTILINE)
        hit = (m is not None and int(m.group(1)) == rid)
    if hit:
        new_body = re.sub(r'^(\s*token\s*=\s*)"[^"]*"', r'\1"' + tok + '"', body, count=1, flags=re.MULTILINE)
        if new_body == body:
            sys.stderr.write(f"ERR: runner {mode} match found but no token line to replace\n"); sys.exit(3)
        out.append(header); out.append(new_body)
        matches += 1
    else:
        out.append(header); out.append(body)
    i += 2
if matches == 0:
    sel = rdesc if mode == "desc" else rid
    sys.stderr.write(f"ERR: runner {mode}={sel!r} not found in config\n"); sys.exit(4)
if matches > 1:
    sel = rdesc if mode == "desc" else rid
    sys.stderr.write(f"ERR: runner {mode}={sel!r} matches {matches} [[runners]] blocks (ambiguous)\n"); sys.exit(5)
p.write_text("".join(out))
sel = rdesc if mode == "desc" else rid
print(f"updated runner {mode}={sel}")
"""


def _build_ssh_argv(host: str, ssh_key: str | None) -> list[str]:
    argv = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes"]
    if ssh_key:
        argv += ["-i", os.path.expanduser(ssh_key)]
    argv.append(host)
    return argv


class GitlabRunnerConfigConsumer:
    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> tuple[str, str]:
        if not consumer.host or not consumer.env_path:
            raise ValueError("gitlab_runner_config consumer requires host + env_path")
        if not consumer.gitlab_runner_id and not consumer.gitlab_runner_description:
            raise ValueError(
                "gitlab_runner_config consumer requires gitlab_runner_description "
                "(preferred for re-register provider) or gitlab_runner_id (legacy)"
            )
        if not new_value:
            raise ValueError("gitlab_runner_config consumer refuses empty value")

        # Selector — description wins (id stale after first re-register rotation).
        if consumer.gitlab_runner_description:
            selector_label = f"desc={consumer.gitlab_runner_description!r}"
        else:
            selector_label = f"id={consumer.gitlab_runner_id}"
        target_label = f"gitlab-runner:{consumer.host}:{consumer.env_path}#{selector_label}"
        if dry_run:
            return "skipped", target_label

        ssh_argv = _build_ssh_argv(consumer.host, consumer.ssh_key)
        cfg_q = shlex.quote(consumer.env_path)
        # Pass both env vars; shim checks RUNNER_DESC first.
        rid_q = shlex.quote(str(consumer.gitlab_runner_id) if consumer.gitlab_runner_id else "")
        rdesc_q = shlex.quote(consumer.gitlab_runner_description or "")
        remote_cmd = (
            f"CFG_PATH={cfg_q} RUNNER_ID={rid_q} RUNNER_DESC={rdesc_q} "
            f"python3 -c {shlex.quote(REMOTE_SHIM)}"
        )
        result = subprocess.run(
            [*ssh_argv, remote_cmd],
            input=new_value, text=True, capture_output=True, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"ssh runner-config write failed (rc={result.returncode}) on {consumer.host}: "
                f"{result.stderr.strip()[:200]}"
            )
        log.info("gitlab_runner_config %s ok: %s", consumer.host, result.stdout.strip())

        for cmd in consumer.restart:
            r = subprocess.run([*ssh_argv, cmd], capture_output=True, text=True, check=False)
            if r.returncode != 0:
                log.warning(
                    "restart command failed on %s (rc=%d): %s",
                    consumer.host, r.returncode, r.stderr.strip()[:200],
                )
        return "ok", target_label
