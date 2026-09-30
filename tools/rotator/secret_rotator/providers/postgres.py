"""ssh-postgres provider — rotates a PostgreSQL user password via SSH + psycopg2.

Connection path:
  ssh -i <pg_ssh_key> <pg_ssh_host> [docker exec -i <pg_container>] python3 -c <shim>

Data flows via stdin as a JSON blob — passwords never appear in process args
or ps output.  admin_key_ref resolves the CURRENT password (needed to open
the initial ALTER ROLE connection); the engine distributes the new value
through the consumer chain (ssh_env, vw_entry, gitlab-ci-var, ...) after this
provider returns.

Schema fields (all under provider:):
  admin_key_ref  vw://item  — resolves the current password for connection
  pg_host        DB host IP / hostname
  pg_port        DB port (default 5432)
  pg_database    DB name
  pg_username    DB user whose password is rotated
  pg_container   docker container to exec into on the SSH host (optional)
  pg_client_image postgres image for psql fallback when no Python driver
  pg_ssh_host    SSH jump host, e.g. d8vee@192.168.0.243
  pg_ssh_key     path to SSH private key, e.g. ~/.ssh/atlas_services
"""
from __future__ import annotations

import json
import os
import secrets
import shlex
import subprocess
import uuid

from secret_rotator.schema import Provider

# Remote shim: reads JSON from stdin, runs ALTER ROLE, exits non-zero on failure.
# Passed to `python3 -c` so stdin is free for JSON piping.
_ALTER_SHIM = r"""
import sys, json
data = json.loads(sys.stdin.read())
try:
    import psycopg2
    from psycopg2 import sql as pgsql
    conn = psycopg2.connect(
        host=data["host"], port=int(data["port"]), dbname=data["database"],
        user=data["username"], password=data["current_pw"], connect_timeout=15
    )
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute(
        pgsql.SQL("ALTER ROLE {} WITH PASSWORD %s").format(
            pgsql.Identifier(data["username"])
        ),
        (data["new_pw"],),
    )
    cur.close()
    conn.close()
    sys.stdout.write("ok\n")
except Exception as e:
    sys.stderr.write("ERR: " + str(e) + "\n")
    sys.exit(1)
"""


def _resolve_current_pw(provider: Provider) -> str:
    ref = provider.admin_key_ref or ""
    if ref.startswith("vw://"):
        item = ref[len("vw://"):]
        out = subprocess.run(
            ["rbw", "get", item], capture_output=True, text=True, check=False
        )
        if out.returncode != 0:
            raise RuntimeError(
                f"rbw get '{item}' failed (exit {out.returncode}): "
                f"{out.stderr.strip()[:200]}"
            )
        v = out.stdout.strip()
        if not v:
            raise RuntimeError(f"rbw get '{item}' returned empty value")
        return v
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(
                f"ssh-postgres admin_key_ref env var '{var}' not set"
            )
        return v
    raise RuntimeError(
        "ssh-postgres provider requires admin_key_ref (vw://item or env://VAR) "
        "to resolve the current DB password for connection"
    )


def _build_ssh_argv(ssh_host: str, ssh_key: str | None) -> list[str]:
    argv = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes"]
    if ssh_key:
        argv += ["-i", os.path.expanduser(ssh_key)]
    argv.append(ssh_host)
    return argv


def _run_alter(provider: Provider, current_pw: str, new_pw: str) -> None:
    if not provider.pg_ssh_host:
        raise RuntimeError("ssh-postgres provider requires pg_ssh_host")
    if not provider.pg_host:
        raise RuntimeError("ssh-postgres provider requires pg_host")
    if not provider.pg_database:
        raise RuntimeError("ssh-postgres provider requires pg_database")
    if not provider.pg_username:
        raise RuntimeError("ssh-postgres provider requires pg_username")

    payload = json.dumps({
        "host": provider.pg_host,
        "port": provider.pg_port,
        "database": provider.pg_database,
        "username": provider.pg_username,
        "current_pw": current_pw,
        "new_pw": new_pw,
    })

    ssh_argv = _build_ssh_argv(provider.pg_ssh_host, provider.pg_ssh_key)

    if provider.pg_container:
        remote_cmd = (
            f"docker exec -i {shlex.quote(provider.pg_container)} "
            f"python3 -c {shlex.quote(_ALTER_SHIM)}"
        )
    elif provider.pg_client_image:
        # Remote Python stdlib parses stdin JSON; psql receives password only
        # through its environment and SQL through stdin, never argv.
        script = (
            "import json, os, subprocess, sys; "
            "d=json.load(sys.stdin); "
            "sql='ALTER ROLE \\\"'+d['username']+'\\\" WITH PASSWORD '+repr(d['new_pw'])+';'; "
            "r=subprocess.run(['docker','run','--rm','-i','--network','host','-e','PGPASSWORD',"
            f"{provider.pg_client_image!r},'psql','-h',d['host'],'-p',str(d['port']),"
            "'-U',d['username'],'-d',d['database']], input=sql, text=True, "
            "env={**os.environ, 'PGPASSWORD': d['current_pw']}, capture_output=True); "
            "sys.stdout.write('ok\\n' if r.returncode == 0 else ''); "
            "sys.stderr.write(r.stderr if r.returncode else ''); sys.exit(r.returncode)"
        )
        remote_cmd = f"python3 -c {shlex.quote(script)}"
    else:
        remote_cmd = f"python3 -c {shlex.quote(_ALTER_SHIM)}"

    argv = ssh_argv + [remote_cmd]

    try:
        result = subprocess.run(
            argv,
            input=payload,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"ssh-postgres ALTER ROLE timed out: {e}") from e

    if result.returncode != 0:
        raise RuntimeError(
            f"ssh-postgres ALTER ROLE failed (exit {result.returncode}): "
            f"{result.stderr.strip()[:300]}"
        )

    if "ok" not in result.stdout:
        raise RuntimeError(
            f"ssh-postgres ALTER ROLE: unexpected remote output: "
            f"{result.stdout.strip()[:200]}"
        )


class SshPostgresProvider:
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        current_pw = _resolve_current_pw(provider)
        new_pw = secrets.token_urlsafe(32)
        _run_alter(provider, current_pw, new_pw)
        key_id = f"pg-rotated-{uuid.uuid4().hex[:8]}"
        return new_pw, key_id

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        return None
