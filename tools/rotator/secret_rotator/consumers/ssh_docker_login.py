"""Atomic remote Docker registry login over SSH stdin.

The secret is supplied only as ``subprocess.run(..., input=...)`` to SSH. The
remote shell passes that stdin directly to ``docker login --password-stdin``.
No heredoc is used, and the token never appears in argv or environment.

The remote script copies the existing Docker config into a mode-0700 temporary
directory, logs in there, verifies an authenticated pull, and only then replaces
the real config atomically with mode 0600. Existing registry entries survive.
"""
from __future__ import annotations

import os
import shlex
import subprocess

from secret_rotator.schema import Consumer


REMOTE_READER = r"""
set -eu
umask 077

case "$DOCKER_CONFIG_PATH" in
  ~/*) config_path="$HOME/${DOCKER_CONFIG_PATH#~/}" ;;
  /*)  config_path="$DOCKER_CONFIG_PATH" ;;
  *)   config_path="$HOME/$DOCKER_CONFIG_PATH" ;;
esac
config_dir=${config_path%/*}
mkdir -p "$config_dir"
chmod 700 "$config_dir"

stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/rotator-docker.XXXXXX")
install_tmp="$config_dir/.config.json.rotator.$$"
cleanup() {
  rm -rf "$stage_dir"
  rm -f "$install_tmp"
}
trap cleanup EXIT HUP INT TERM

if [ -f "$config_path" ]; then
  cp "$config_path" "$stage_dir/config.json"
  chmod 600 "$stage_dir/config.json"
fi

docker --config "$stage_dir" login \
  --username "$DOCKER_USERNAME" \
  --password-stdin "$DOCKER_REGISTRY" >/dev/null
docker --config "$stage_dir" pull "$DOCKER_VERIFY_IMAGE" >/dev/null

test -f "$stage_dir/config.json"
cp "$stage_dir/config.json" "$install_tmp"
chmod 600 "$install_tmp"
mv "$install_tmp" "$config_path"

# Verify the installed config, not just the staging copy.
docker --config "$config_dir" pull "$DOCKER_VERIFY_IMAGE" >/dev/null
"""


def _resolve_username(ref: str) -> str:
    if ref.startswith("env://"):
        name = ref[len("env://"):]
        value = os.environ.get(name)
        if not value:
            raise RuntimeError(f"Docker username env var '{name}' is unset")
        return value
    if ref.startswith("vw://"):
        item_and_field = ref[len("vw://"):]
        item = item_and_field.split("#", 1)[0]
        field = item_and_field.split("#", 1)[1] if "#" in item_and_field else "username"
        result = subprocess.run(
            ["rbw", "get", "--field", field, item],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if result.returncode != 0 or not result.stdout.rstrip("\n"):
            raise RuntimeError(f"Docker username unresolved from Vaultwarden item '{item}'")
        return result.stdout.rstrip("\n")
    raise RuntimeError("docker_username_ref must use vw:// or env://")


def _ssh_argv(host: str, ssh_key: str | None) -> list[str]:
    argv = [
        "ssh",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "BatchMode=yes",
    ]
    if ssh_key:
        argv.extend(["-i", os.path.expanduser(ssh_key)])
    argv.append(host)
    return argv


class SshDockerLoginConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> tuple[str, str]:
        required = {
            "host": consumer.host,
            "docker_registry": consumer.docker_registry,
            "docker_username_ref": consumer.docker_username_ref,
            "docker_verify_image": consumer.docker_verify_image,
            "docker_config_path": consumer.docker_config_path,
        }
        missing = [name for name, value in required.items() if not value]
        if missing:
            raise ValueError(
                "ssh_docker_login consumer missing required field(s): "
                + ", ".join(missing)
            )
        if not new_value:
            raise ValueError("ssh_docker_login refuses an empty token")
        registry = str(consumer.docker_registry)
        image = str(consumer.docker_verify_image)
        if not image.startswith(registry.rstrip("/") + "/"):
            raise ValueError("docker_verify_image must belong to docker_registry")

        target = f"ssh:{consumer.host}:{consumer.docker_config_path}#{registry}"
        if dry_run:
            return "skipped", target

        username = _resolve_username(str(consumer.docker_username_ref))
        remote_cmd = " ".join(
            [
                f"DOCKER_REGISTRY={shlex.quote(registry)}",
                f"DOCKER_USERNAME={shlex.quote(username)}",
                f"DOCKER_VERIFY_IMAGE={shlex.quote(image)}",
                f"DOCKER_CONFIG_PATH={shlex.quote(str(consumer.docker_config_path))}",
                "sh",
                "-c",
                shlex.quote(REMOTE_READER),
            ]
        )
        result = subprocess.run(
            [*_ssh_argv(str(consumer.host), consumer.ssh_key), remote_cmd],
            input=new_value,
            text=True,
            capture_output=True,
            check=False,
            timeout=180,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"remote Docker login/pull failed on {consumer.host} "
                f"(rc={result.returncode})"
            )
        return "ok", target
