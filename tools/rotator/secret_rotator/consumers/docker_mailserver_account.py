"""Rotate an existing Docker Mailserver mailbox password over SSH.

The secret is piped to `setup email update` on stdin and never appears in
local or remote argv. This consumer only updates existing mailboxes; account
creation and alias management remain explicit operator operations.
"""
from __future__ import annotations

import logging
import os
import shlex
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.docker_mailserver_account")

# Inline copy of the dreamfyre safety guard (mirrors ssh_json_field /
# sqlite_field — independent so MR ordering vs audit_consumers doesn't
# matter).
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


def _ssh_argv(host: str, ssh_key: str | None) -> list[str]:
    argv = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes"]
    if ssh_key:
        argv += ["-i", os.path.expanduser(ssh_key)]
    return [*argv, host]


class DockerMailserverAccountConsumer:
    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> tuple[str, str]:
        if not consumer.host or not consumer.mailbox or not consumer.docker_container:
            raise ValueError("docker_mailserver_account requires host + mailbox + docker_container")
        if not new_value:
            raise ValueError("docker_mailserver_account refuses empty value")
        if _is_never_ssh(consumer.host):
            raise ValueError(
                f"docker_mailserver_account refuses to SSH dreamfyre/.240 ({consumer.host})"
            )
        target = f"docker-mailserver:{consumer.host}:{consumer.docker_container}:{consumer.mailbox}"
        if dry_run:
            return "skipped", target

        # Password is stdin to Docker Mailserver's non-echoing prompt, never argv.
        # On the live host (awayserver01) the ubuntu user has no direct docker.sock
        # access — plain `docker` is denied; only `sudo -n docker` works.
        sudo_prefix = "sudo -n " if consumer.dms_sudo else ""
        remote = (
            f"{sudo_prefix}docker exec -i {shlex.quote(consumer.docker_container)} "
            f"setup email update {shlex.quote(consumer.mailbox)}"
        )
        result = subprocess.run(
            [*_ssh_argv(consumer.host, consumer.ssh_key), remote],
            input=new_value + "\n",
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(
                f"docker-mailserver account update failed (rc={result.returncode}) "
                f"on {consumer.host}: {result.stderr.strip()[:200]}"
            )
        log.info("docker-mailserver account updated: %s", target)
        return "ok", target
