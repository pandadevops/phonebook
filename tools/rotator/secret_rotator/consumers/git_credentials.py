"""git_credentials consumer (PAN-954) — write entry to remote ~/.git-credentials.

Closes the gap documented on the gitlab-deploy-token-agent-response-vm2
entry: the file uses git's native credential-store format
(`scheme://user:token@host`) rather than KEY=VALUE env, so ssh_env
cannot serve it. This consumer ports the same SSH+stdin security
model: token reaches the remote via a python shim's stdin, never
through argv (no ps / shell history / sshd accept-env leak).

Match key for in-place line replace: (scheme, username, url_host).
That tuple keys each entry git credential helper uses, so replacing
on it preserves any other host entries in the file.

Schema fields (Consumer):
  host                  ssh target ("user@host")
  ssh_key               optional private-key path (~ expansion supported)
  credential_path       remote ~/.git-credentials path
  credential_url_host   the HOST in `scheme://user:tok@HOST`
  credential_username   the USER in `scheme://USER:tok@host`
  credential_scheme     default "https"
  restart               optional list of remote shell commands run after

File mode: shim writes/maintains 0600 (git credential-store would
reject world-readable files at runtime).
"""
from __future__ import annotations

import logging
import os
import shlex
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.git_credentials")


REMOTE_SHIM = r"""
import sys, os, pathlib, re
tok = sys.stdin.read().strip()
if not tok:
    sys.stderr.write("ERR: empty token from stdin\n"); sys.exit(2)
p = pathlib.Path(os.environ["CRED_PATH"])
scheme = os.environ["CRED_SCHEME"]
host = os.environ["CRED_HOST"]
user = os.environ["CRED_USER"]
line = scheme + "://" + user + ":" + tok + "@" + host
src = p.read_text() if p.exists() else ""
pat = r"^" + re.escape(scheme) + r"://" + re.escape(user) + r":[^@\s]*@" + re.escape(host) + r"\s*$"
new = re.sub(pat, line, src, count=1, flags=re.MULTILINE)
if new == src:
    if src and not src.endswith("\n"):
        src += "\n"
    new = src + line + "\n"
# Write atomically via temp file + rename, then chmod 600.
tmp = p.with_suffix(p.suffix + ".tmp.gcr")
tmp.write_text(new)
os.chmod(tmp, 0o600)
os.replace(tmp, p)
os.chmod(p, 0o600)
print("updated " + scheme + "://" + user + "@" + host)
"""


def _build_ssh_argv(host: str, ssh_key: str | None) -> list[str]:
    argv = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes"]
    if ssh_key:
        argv += ["-i", os.path.expanduser(ssh_key)]
    argv.append(host)
    return argv


class GitCredentialsConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> tuple[str, str]:
        if not consumer.host:
            raise ValueError("git_credentials consumer requires host")
        if not consumer.credential_path:
            raise ValueError("git_credentials consumer requires credential_path")
        if not consumer.credential_url_host:
            raise ValueError("git_credentials consumer requires credential_url_host")
        if not consumer.credential_username:
            raise ValueError("git_credentials consumer requires credential_username")
        if not new_value:
            raise ValueError("git_credentials consumer refuses empty value")

        scheme = consumer.credential_scheme or "https"
        target_label = (
            f"git-creds:{consumer.host}:{consumer.credential_path}"
            f"#{scheme}://{consumer.credential_username}@{consumer.credential_url_host}"
        )

        if dry_run:
            return "skipped", target_label

        ssh_argv = _build_ssh_argv(consumer.host, consumer.ssh_key)
        env_prelude = (
            f"CRED_PATH={shlex.quote(consumer.credential_path)} "
            f"CRED_SCHEME={shlex.quote(scheme)} "
            f"CRED_HOST={shlex.quote(consumer.credential_url_host)} "
            f"CRED_USER={shlex.quote(consumer.credential_username)} "
        )
        remote_cmd = env_prelude + f"python3 -c {shlex.quote(REMOTE_SHIM)}"

        result = subprocess.run(
            [*ssh_argv, remote_cmd],
            input=new_value,
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"ssh write failed (rc={result.returncode}) on {consumer.host}: "
                f"{result.stderr.strip()[:200]}"
            )
        log.info("git_credentials %s ok: %s", consumer.host, result.stdout.strip())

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
