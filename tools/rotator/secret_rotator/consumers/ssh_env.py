"""ssh_env consumer — write a KEY=VALUE line into a remote .env over SSH.

Ports the token-via-stdin pattern from `scripts/bws-propagate.sh`. The
new value is piped to a `python3 -c` shim on the remote — never present
in argv (so it doesn't show in `ps`, doesn't end up in shell history,
doesn't get logged by SSH agents).

Schema fields:
  consumer.host       → ssh target ("user@host")
  consumer.ssh_key    → optional private-key path (~ expansion supported)
  consumer.env_path   → remote file path
  consumer.env_var    → key name in the .env
  consumer.restart    → list of remote shell commands to run after update

Failure modes:
- ssh exit != 0 raises RuntimeError
- restart command failure is reported but does NOT abort (matches legacy)
- empty new_value rejected upfront

Verifier guidance: pair with `noop` or `http_200` against the dependent
service. The .env line write itself is implicit verify (shim prints
"updated" on success and exits 0).
"""
from __future__ import annotations

import logging
import os
import shlex
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.ssh_env")

REMOTE_SHIM = r"""
import sys, pathlib, re, os
tok = sys.stdin.read().strip()
if not tok:
    sys.stderr.write("ERR: empty token from stdin\n"); sys.exit(2)
p = pathlib.Path(os.environ["ENV_PATH"])
key = os.environ["ENV_KEY"]
src = p.read_text() if p.exists() else ""
pat = r"^" + re.escape(key) + r"=.*$"
new = re.sub(pat, key + "=" + tok, src, count=0, flags=re.MULTILINE)
if new == src:
    if src and not src.endswith("\n"):
        src += "\n"
    new = src + key + "=" + tok + "\n"
p.write_text(new)
print("updated " + key)
"""


def _build_ssh_argv(host: str, ssh_key: str | None) -> list[str]:
    argv = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes"]
    if ssh_key:
        expanded = os.path.expanduser(ssh_key)
        argv += ["-i", expanded]
    argv.append(host)
    return argv


class SshEnvConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> tuple[str, str]:
        if not consumer.host or not consumer.env_path or not consumer.env_var:
            raise ValueError("ssh_env consumer requires host + env_path + env_var")
        if not new_value:
            raise ValueError("ssh_env consumer refuses empty value")

        # PAN-815 — render new_value into value_template if set. The template
        # uses a literal `{value}` placeholder, e.g.
        #   "postgresql://user:{value}@host:5432/db"
        # The rendered string becomes the env-var payload written to the
        # remote .env (still via stdin, never argv).
        if consumer.value_template:
            if "{value}" not in consumer.value_template:
                raise ValueError(
                    "ssh_env value_template must contain '{value}' placeholder"
                )
            payload = consumer.value_template.replace("{value}", new_value)
        else:
            payload = new_value

        target_label = f"ssh:{consumer.host}:{consumer.env_path}#{consumer.env_var}"

        if dry_run:
            return "skipped", target_label

        ssh_argv = _build_ssh_argv(consumer.host, consumer.ssh_key)
        # Pass ENV_PATH/ENV_KEY via env on remote side. Use SendEnv? No —
        # rely on a wrapping `env` invocation built into the remote command.
        env_path_q = shlex.quote(consumer.env_path)
        env_key_q = shlex.quote(consumer.env_var)
        remote_cmd = (
            f"ENV_PATH={env_path_q} ENV_KEY={env_key_q} "
            f"python3 -c {shlex.quote(REMOTE_SHIM)}"
        )
        result = subprocess.run(
            [*ssh_argv, remote_cmd],
            input=payload,
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"ssh write failed (rc={result.returncode}) on {consumer.host}: "
                f"{result.stderr.strip()[:200]}"
            )
        log.info("ssh_env %s ok: %s", consumer.host, result.stdout.strip())

        for cmd in consumer.restart:
            r = subprocess.run(
                [*ssh_argv, cmd],
                capture_output=True,
                text=True,
                check=False,
            )
            if r.returncode != 0:
                log.warning(
                    "restart command failed on %s (rc=%d): %s",
                    consumer.host,
                    r.returncode,
                    r.stderr.strip()[:200],
                )

        return "ok", target_label
