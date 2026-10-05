"""Update one Docker Mailserver Postfix SASL relay mapping over SSH.

The generated Postfix credential file is mounted at
`/tmp/docker-mailserver/postfix-sasl-password.cf` in the mail container.
Writes are atomic, restricted to mode 0600, and credential data travels only
through stdin. Postfix is reloaded after a successful replacement.

The mapping line format follows DMS ``setup relay add-auth`` (v14
``target/scripts/helpers/relay.sh`` → ``postfix-sasl-password.cf``):
``@<relay-domain> <username>:<password>`` — a SENDER-domain key plus the SMTP
AUTH credentials, NOT the ``[host]:port`` endpoint from ``postfix-relaymap.cf``.

The SMTP AUTH username is either ``relay_username`` (explicit, non-secret) or,
when ``relay_vw_item_name`` is set, the ``user`` metadata field of that
Vaultwarden item read from ``rbw list --raw`` (metadata-only; the item's
secret/password value is never fetched or emitted).

NEVER targets dreamfyre/.240 (inline guard, mirrors ssh_json_field).
"""
from __future__ import annotations

import json
import logging
import os
import shlex
import shutil
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.docker_mailserver_relay")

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


# The remote shim receives all secret-bearing data via stdin. Fields are
# non-secret config passed as environment values in the remote command.
REMOTE_SHIM = r"""
import os, pathlib, sys, tempfile
path = pathlib.Path(os.environ['DMS_RELAY_PATH'])
domain = os.environ['DMS_RELAY_DOMAIN']
username = os.environ['DMS_RELAY_USERNAME']
value = sys.stdin.read().rstrip('\n')
if not value or '\n' in value or '\r' in value:
    sys.stderr.write('ERR: invalid empty or multiline relay credential\n'); sys.exit(2)
if not domain or any(c in domain for c in '\r\n| '):
    sys.stderr.write('ERR: invalid relay domain\n'); sys.exit(2)
if not username or any(c in username for c in '\r\n| '):
    sys.stderr.write('ERR: invalid relay username\n'); sys.exit(2)
line = f'@{domain} {username}:{value}'
try:
    original = path.read_text() if path.exists() else ''
    lines = [x for x in original.splitlines() if not x.startswith(f'@{domain} ')]
    lines.append(line)
    content = '\n'.join(lines) + '\n'
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.postfix-sasl-', dir=str(path.parent))
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise
except Exception as exc:
    sys.stderr.write(f'ERR: relay mapping update failed ({type(exc).__name__})\n'); sys.exit(3)
print('updated relay mapping')
"""


def _vault_username(item_name: str, runner=None) -> str:
    """Return an rbw item's username without emitting it to logs or stdout.

    Uses `rbw list --raw` — a METADATA-ONLY listing (id/name/user/…). The
    item's secret value is never fetched, and only the `user` field of the
    exactly-matching item is returned. `user` is non-secret metadata; the
    password being rotated still travels exclusively on the SSH stdin pipe.
    """
    if runner is None:
        runner = subprocess.run
        binary = os.environ.get("ROTATOR_VW_BIN") or shutil.which("rbw")
        if not binary:
            raise RuntimeError("docker_mailserver_relay requires rbw for username lookup")
    else:
        # Injected runner (tests): the real binary is never invoked.
        binary = os.environ.get("ROTATOR_VW_BIN") or "rbw"
    result = runner(
        [binary, "list", "--raw"], capture_output=True, text=True, check=False, timeout=20
    )
    if result.returncode:
        raise RuntimeError("docker_mailserver_relay could not list vault metadata")
    try:
        entries = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("docker_mailserver_relay received invalid vault metadata") from exc
    if not isinstance(entries, list):
        raise RuntimeError("docker_mailserver_relay received invalid vault metadata")
    matches = [entry for entry in entries if entry.get("name") == item_name]
    if len(matches) != 1:
        raise RuntimeError("docker_mailserver_relay requires exactly one matching vault item")
    username = matches[0].get("user")
    if not isinstance(username, str) or not username:
        raise RuntimeError("docker_mailserver_relay vault item has no username metadata")
    return username


def _ssh_argv(host: str, ssh_key: str | None) -> list[str]:
    argv = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes"]
    if ssh_key:
        argv += ["-i", os.path.expanduser(ssh_key)]
    return [*argv, host]


class DockerMailserverRelayConsumer:
    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> tuple[str, str]:
        if not all((consumer.host, consumer.docker_container, consumer.relay_domain,
                    consumer.relay_path)) or not (consumer.relay_username or consumer.relay_vw_item_name):
            raise ValueError(
                "docker_mailserver_relay requires host + docker_container + relay_domain "
                "+ relay_path + relay_username or relay_vw_item_name"
            )
        if not new_value:
            raise ValueError("docker_mailserver_relay refuses empty value")
        if _is_never_ssh(consumer.host):
            raise ValueError(
                f"docker_mailserver_relay refuses to SSH dreamfyre/.240 ({consumer.host})"
            )
        target = f"docker-mailserver:{consumer.host}:{consumer.relay_domain}"
        if dry_run:
            return "skipped", target
        username = consumer.relay_username or _vault_username(consumer.relay_vw_item_name or "")
        if any(c in username for c in "\r\n| "):
            raise ValueError("docker_mailserver_relay username metadata has unsupported characters")

        # On the live host (awayserver01) the ubuntu user has no direct
        # docker.sock access — plain `docker` is denied; only `sudo -n docker`
        # works. Configurable per consumer via dms_sudo (default True).
        sudo_prefix = "sudo -n " if consumer.dms_sudo else ""

        # Fail closed if relay_path does not exist INSIDE the container.
        # DMS mounts the host config dir at /tmp/docker-mailserver, so a host
        # path (e.g. /srv/incoming-mail/config/...) would otherwise silently
        # create a stray file in-container that DMS never reads.
        probe = (
            f"test -f {shlex.quote(consumer.relay_path)}"
        )
        check = subprocess.run(
            [*_ssh_argv(consumer.host, consumer.ssh_key),
             f"{sudo_prefix}docker exec {shlex.quote(consumer.docker_container)} "
             f"sh -c {shlex.quote(probe)}"],
            text=True,
            capture_output=True,
            check=False,
        )
        if check.returncode:
            raise RuntimeError(
                f"docker_mailserver_relay relay_path {consumer.relay_path!r} not "
                f"found inside container {consumer.docker_container!r} on "
                f"{consumer.host}: {check.stderr.strip()[:200]}"
            )

        env = " ".join(
            f"-e {shlex.quote(key + '=' + value)}"
            for key, value in (
                ("DMS_RELAY_PATH", consumer.relay_path),
                ("DMS_RELAY_DOMAIN", consumer.relay_domain),
                # Resolved username (explicit or vault-looked-up) — NOT
                # consumer.relay_username, which is None on the vault path.
                ("DMS_RELAY_USERNAME", username),
            )
        )
        remote = (
            f"{sudo_prefix}docker exec -i {env} {shlex.quote(consumer.docker_container)} "
            f"python3 -c {shlex.quote(REMOTE_SHIM)}"
        )
        write = subprocess.run(
            [*_ssh_argv(consumer.host, consumer.ssh_key), remote],
            input=new_value,
            text=True,
            capture_output=True,
            check=False,
        )
        if write.returncode:
            raise RuntimeError(
                f"docker-mailserver relay update failed (rc={write.returncode}) "
                f"on {consumer.host}: {write.stderr.strip()[:200]}"
            )

        reload_cmd = (
            f"{sudo_prefix}docker exec {shlex.quote(consumer.docker_container)} "
            "postfix reload"
        )
        reload = subprocess.run(
            [*_ssh_argv(consumer.host, consumer.ssh_key), reload_cmd],
            text=True,
            capture_output=True,
            check=False,
        )
        if reload.returncode:
            raise RuntimeError(
                f"docker-mailserver relay updated but Postfix reload failed "
                f"(rc={reload.returncode}) on {consumer.host}: {reload.stderr.strip()[:200]}"
            )
        log.info("docker-mailserver relay mapping updated: %s", target)
        return "ok", target
