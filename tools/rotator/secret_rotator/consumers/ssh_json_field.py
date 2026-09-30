"""ssh_json_field — PAN-1113 consumer: set one top-level key in a remote JSON file.

Original use case (artemis tg-skill-router HTTP-ingest receiver, DECOMMISSIONED
2026-06-25): a remote headless host read its auth secret from a cold-boot cache
(`~/.cache/tg-skill-router/secrets.json`, chmod 600) because rbw + pinentry there
were GUI-only — headless launchd couldn't unlock interactively, so the JSON cache
was canonical at startup. That receiver + `tg-router-webhook-secret` are now retired
(the dispatcher ENGINE runs on d8vee-lap in poll mode, which loads the infrabot token
via phonebook — it never used this path). The consumer stays generic: set one
top-level key in any remote JSON cache over SSH+stdin — re-point if a future service
needs the same headless-cache pattern.

Mirrors ssh_env: the new value is piped to a `python3 -c` shim on the remote via
STDIN — never in argv (so it doesn't show in `ps`, history, or SSH agent logs).
The shim reads the JSON, sets `data[json_field] = value`, and writes it back
atomically (`os.replace`) with mode 600.

Schema fields:
  consumer.host        → ssh target ("user@host")
  consumer.ssh_key     → optional private-key path (~ expansion supported)
  consumer.json_path   → remote JSON file path
  consumer.json_field  → top-level key to set
  consumer.restart     → optional list of post-write remote shell commands

NEVER targets dreamfyre/.240 (inline guard, mirrors sqlite_field).
"""
from __future__ import annotations

import logging
import os
import shlex
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.ssh_json_field")

# Inline dreamfyre safety guard (mirrors sqlite_field — independent so MR
# ordering vs audit_consumers doesn't matter).
_NEVER_SSH_HOSTS = frozenset({
    "192.168.0.240", "dreamfyre",
    "d8vee@192.168.0.240", "d8vee@dreamfyre",
})


def _is_never_ssh(host: str) -> bool:
    h = (host or "").strip()
    if not h:
        return False
    if h in _NEVER_SSH_HOSTS:
        return True
    return "@" in h and h.split("@", 1)[1] in _NEVER_SSH_HOSTS


# Atomic JSON-field write. Reads stdin (the value), fails loud on empty input or
# an unparseable / non-object existing file, then os.replace's a 600-mode temp.
REMOTE_SHIM = r"""
import sys, os, json, pathlib, tempfile
val = sys.stdin.read().strip()
if not val:
    sys.stderr.write("ERR: empty value from stdin\n"); sys.exit(2)
p = pathlib.Path(os.environ["JSON_PATH"]).expanduser()
field = os.environ["JSON_FIELD"]
data = {}
if p.exists():
    try:
        data = json.loads(p.read_text() or "{}")
    except Exception as e:
        sys.stderr.write("ERR: existing JSON unparseable: %s\n" % e); sys.exit(3)
    if not isinstance(data, dict):
        sys.stderr.write("ERR: top-level JSON is not an object\n"); sys.exit(3)
data[field] = val
p.parent.mkdir(parents=True, exist_ok=True)
fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".rot-", suffix=".json")
try:
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, str(p))
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
print("updated " + field)
"""


def _build_ssh_argv(host: str, ssh_key: str | None) -> list[str]:
    argv = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes"]
    if ssh_key:
        argv += ["-i", os.path.expanduser(ssh_key)]
    argv.append(host)
    return argv


class SshJsonFieldConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> tuple[str, str]:
        if not consumer.host or not consumer.json_path or not consumer.json_field:
            raise ValueError(
                "ssh_json_field consumer requires host + json_path + json_field"
            )
        if not new_value:
            raise ValueError("ssh_json_field consumer refuses empty value")
        if _is_never_ssh(consumer.host):
            raise ValueError(
                f"ssh_json_field refuses to SSH dreamfyre/.240 ({consumer.host})"
            )

        target_label = (
            f"ssh-json:{consumer.host}:{consumer.json_path}#{consumer.json_field}"
        )
        if dry_run:
            return "skipped", target_label

        ssh_argv = _build_ssh_argv(consumer.host, consumer.ssh_key)
        remote_cmd = (
            f"JSON_PATH={shlex.quote(consumer.json_path)} "
            f"JSON_FIELD={shlex.quote(consumer.json_field)} "
            f"python3 -c {shlex.quote(REMOTE_SHIM)}"
        )
        result = subprocess.run(
            [*ssh_argv, remote_cmd],
            input=new_value,
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"ssh_json_field write failed (rc={result.returncode}) on "
                f"{consumer.host}: {result.stderr.strip()[:200]}"
            )
        log.info("ssh_json_field %s ok: %s", consumer.host, result.stdout.strip())

        for cmd in consumer.restart or []:
            r = subprocess.run(
                [*ssh_argv, cmd], capture_output=True, text=True, check=False,
            )
            if r.returncode != 0:
                log.warning(
                    "restart command failed on %s (rc=%d): %s",
                    consumer.host, r.returncode, r.stderr.strip()[:200],
                )
        return "ok", target_label
