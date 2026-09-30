"""cf_tunnel_creds_json consumer — write rotated CF Tunnel creds.json on remote.

Pairs with `saas-cf-tunnel` provider for cred-managed cloudflared deployments
(NOT token-mode). Provider returns a connector token (base64-encoded JSON
`{a: account_tag, t: tunnel_id, s: tunnel_secret}`); this consumer decodes
that to the creds.json shape cloudflared expects on disk:

    {"AccountTag": "...", "TunnelID": "...", "TunnelSecret": "..."}

…and SSH-writes it to the remote path mounted into the cloudflared container.
After write, runs each `restart` command (typically `sudo docker restart
cloudflared`).

Schema fields:
  consumer.host       ssh target ("user@host")
  consumer.ssh_key    optional private-key path
  consumer.env_path   remote path to creds.json (e.g. /opt/observability/cloudflared-creds.json)
  consumer.use_sudo   true if remote path needs sudo for write (default false)
  consumer.restart    list of remote shell commands

Failure modes:
- token not valid base64 / not valid JSON / missing a/t/s keys → ValueError
- ssh exit != 0 → RuntimeError
- restart cmd failure → logged warning, does NOT abort (matches ssh_env)

Why not just write to TUNNEL_TOKEN .env? Because cred-managed cloudflared
ignores `--token` and reads its secret from the creds.json file mount.
Migrating the tunnel to token-mode in-place is non-trivial (see
`feedback_cf_tunnel_cred_to_token_no_inplace`); this consumer keeps
existing deployments unchanged while still automating rotation.
"""
from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import shlex
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.cf_tunnel_creds_json")


def _decode_connector_token(token: str) -> dict[str, str]:
    """Decode CF connector token to creds.json shape.

    Connector token = base64(json({"a": acct_tag, "t": tunnel_id, "s": tunnel_secret})).
    Returns dict ready to json.dumps as creds.json content.

    Raises ValueError on malformed input.
    """
    if not token:
        raise ValueError("empty connector token")
    # CF connector tokens are URL-safe base64 (no padding, sometimes padded).
    # Try standard, then urlsafe, then add padding.
    payload_bytes = None
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            padded = token + "=" * (-len(token) % 4)
            payload_bytes = decoder(padded)
            break
        except (binascii.Error, ValueError):
            continue
    if payload_bytes is None:
        raise ValueError("connector token is not valid base64")
    try:
        payload = json.loads(payload_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ValueError(f"connector token decoded but JSON parse failed: {e}") from None
    if not isinstance(payload, dict):
        raise ValueError(f"connector token JSON is not an object: {type(payload).__name__}")
    a, t, s = payload.get("a"), payload.get("t"), payload.get("s")
    if not (a and t and s):
        raise ValueError(
            f"connector token JSON missing a/t/s keys: present={list(payload.keys())}"
        )
    return {
        "AccountTag": str(a),
        "TunnelID": str(t),
        "TunnelSecret": str(s),
    }


REMOTE_SHIM = r"""
import sys, os, pathlib, json, tempfile
data = sys.stdin.read()
if not data:
    sys.stderr.write("ERR: empty stdin\n"); sys.exit(2)
# Validate JSON is well-formed before write.
try:
    parsed = json.loads(data)
except ValueError as e:
    sys.stderr.write(f"ERR: stdin not valid JSON: {e}\n"); sys.exit(3)
for k in ("AccountTag", "TunnelID", "TunnelSecret"):
    if not parsed.get(k):
        sys.stderr.write(f"ERR: missing {k}\n"); sys.exit(4)
target = pathlib.Path(os.environ["CREDS_PATH"])
target.parent.mkdir(parents=True, exist_ok=True)
# atomic: write + rename
fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".creds-", suffix=".json")
os.close(fd)
tmpp = pathlib.Path(tmp)
tmpp.write_text(data)
os.chmod(tmpp, 0o600)
os.replace(tmpp, target)
print(f"wrote {target}")
"""


def _build_ssh_argv(host: str, ssh_key: str | None) -> list[str]:
    argv = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes"]
    if ssh_key:
        argv += ["-i", os.path.expanduser(ssh_key)]
    argv.append(host)
    return argv


class CfTunnelCredsJsonConsumer:
    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> tuple[str, str]:
        if not consumer.host or not consumer.env_path:
            raise ValueError("cf_tunnel_creds_json consumer requires host + env_path")
        if not new_value:
            raise ValueError("cf_tunnel_creds_json refuses empty value")

        creds = _decode_connector_token(new_value)
        # Sanity: target_label is non-secret descriptor for state file.
        target_label = (
            f"cf-tunnel-creds-json:{consumer.host}:{consumer.env_path}#"
            f"tunnel={creds['TunnelID']}"
        )
        if dry_run:
            return "skipped", target_label

        creds_json = json.dumps(creds)
        ssh_argv = _build_ssh_argv(consumer.host, consumer.ssh_key)
        creds_path_q = shlex.quote(consumer.env_path)
        # Pi4 + atlas have NOPASSWD per CLAUDE.md — sudo without TTY is OK.
        # For password-required hosts, use_sudo=true would also fail (per
        # feedback_sudo_stdin_pipe_incompatible) — operator must arrange
        # NOPASSWD or run rotator as root-equivalent.
        sudo_prefix = "sudo " if consumer.use_sudo else ""
        remote_cmd = (
            f"CREDS_PATH={creds_path_q} {sudo_prefix}python3 -c {shlex.quote(REMOTE_SHIM)}"
        )
        result = subprocess.run(
            [*ssh_argv, remote_cmd],
            input=creds_json, text=True, capture_output=True, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"cf_tunnel_creds_json write failed (rc={result.returncode}) on "
                f"{consumer.host}: {result.stderr.strip()[:200]}"
            )
        log.info("cf_tunnel_creds_json %s ok: %s", consumer.host, result.stdout.strip())

        for cmd in consumer.restart:
            r = subprocess.run([*ssh_argv, cmd], capture_output=True, text=True, check=False)
            if r.returncode != 0:
                log.warning(
                    "restart command failed on %s (rc=%d): %s",
                    consumer.host, r.returncode, r.stderr.strip()[:200],
                )
        return "ok", target_label
