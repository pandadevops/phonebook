"""sqlite_field — PAN-845 generic consumer for SQLite JSON-field rotation.

Targets a single JSON path inside a column of a SQLite row, identified by a
column = value selector. Use case: Uptime Kuma's `notification.config`
column stores a JSON blob holding `telegramBotToken`; a rotation must
update that one path without touching the rest of the JSON.

Default execution model: SSH to `consumer.host`, run sqlite3 in a docker
container (`consumer.docker_container` set) or directly on the host
(`docker_container` unset). The query is parameterized via sqlite3's
`-cmd` so the new value never lands in `ps`/`history`.

NEVER targets dreamfyre (.240) — `is_never_ssh` from audit_consumers is
imported and any matching host raises ValueError. Use a Portainer-driven
path for dreamfyre-hosted SQLite (none today; future PAN ticket if needed).

Manifest schema fields:
  consumer.host                — SSH target (`user@host`)
  consumer.ssh_key             — path to SSH private key
  consumer.sqlite_db_path      — absolute DB path on the remote host (or
                                 inside the container if docker_container set)
  consumer.docker_container    — optional; runs sqlite3 via `docker exec`
  consumer.sqlite_table        — table name (e.g. "notification")
  consumer.sqlite_key_column   — column to match on (e.g. "name")
  consumer.sqlite_key_value    — value to match (e.g. "pandaops-infrabot")
  consumer.sqlite_value_column — column carrying the JSON (e.g. "config")
  consumer.sqlite_json_path    — json_set path (e.g. "$.telegramBotToken")
  consumer.restart             — optional list of post-write shell commands
                                 (e.g. ["docker restart uptime-kuma"])

Verify: a separate `sqlite_field_value` verifier could read the row back
and confirm the new value lands; left for a follow-up MR (out-of-scope
here; ticket scope is the consumer kind itself).
"""
from __future__ import annotations

import shutil
import subprocess
from secret_rotator.schema import Consumer

# Inline copy of the dreamfyre safety guard (audit_consumers ships in
# PAN-421 — keep this independent so MR ordering doesn't matter).
_NEVER_SSH_HOSTS = frozenset({
    "192.168.0.240",
    "dreamfyre",
    "d8vee@192.168.0.240",
    "d8vee@dreamfyre",
})


def _is_never_ssh(host: str) -> bool:
    h = (host or "").strip()
    if not h:
        return False
    if h in _NEVER_SSH_HOSTS:
        return True
    if "@" in h and h.split("@", 1)[1] in _NEVER_SSH_HOSTS:
        return True
    return False


class SqliteFieldConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> tuple[str, str]:
        required = (
            "host",
            "sqlite_db_path",
            "sqlite_table",
            "sqlite_key_column",
            "sqlite_key_value",
            "sqlite_value_column",
            "sqlite_json_path",
        )
        for f in required:
            if not getattr(consumer, f, None):
                raise ValueError(f"sqlite_field consumer requires {f}")

        if _is_never_ssh(consumer.host):
            raise ValueError(
                f"sqlite_field refuses to SSH dreamfyre/.240 ({consumer.host}); "
                "use Portainer env 4 path or a different host"
            )

        target_label = (
            f"sqlite:{consumer.host}:{consumer.sqlite_db_path}"
            f"#{consumer.sqlite_table}/{consumer.sqlite_value_column}"
            f"/{consumer.sqlite_json_path}"
        )

        if dry_run:
            return "skipped", target_label

        if shutil.which("ssh") is None:
            raise RuntimeError("ssh binary not on PATH — required for sqlite_field consumer")

        # json_set is the load-bearing operator. Use parameter binding to
        # avoid shell-escape footguns on the value; the path is a literal.
        sql = (
            f"UPDATE {consumer.sqlite_table} "
            f"SET {consumer.sqlite_value_column} = json_set("
            f"{consumer.sqlite_value_column}, '{consumer.sqlite_json_path}', :v) "
            f"WHERE {consumer.sqlite_key_column} = :k;"
        )

        sqlite_cmd = ["sqlite3", consumer.sqlite_db_path]
        if consumer.docker_container:
            remote = (
                f"docker exec -i {consumer.docker_container} "
                f"sqlite3 {consumer.sqlite_db_path}"
            )
        else:
            remote = f"sqlite3 {consumer.sqlite_db_path}"

        # Feed the parameterized statement on stdin so `new_value` never
        # reaches argv / process listing on the remote. `SELECT changes();`
        # makes the UPDATE fail-loud: sqlite3 exits 0 even when the WHERE
        # selector matches 0 rows (PAN-1108 — a stale row location after a
        # migration silently left a revoked token live for hours).
        stdin_payload = (
            f".parameter set :v {new_value!r}\n"
            f".parameter set :k {consumer.sqlite_key_value!r}\n"
            f"{sql}\n"
            f"SELECT changes();\n"
        )

        ssh_cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]
        if consumer.ssh_key:
            ssh_cmd.extend(["-i", consumer.ssh_key])
        ssh_cmd.extend([consumer.host, remote])

        result = subprocess.run(
            ssh_cmd,
            input=stdin_payload,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"sqlite_field UPDATE failed rc={result.returncode}: "
                f"{(result.stderr or '').strip()[:300]}"
            )

        # Fail-loud on a 0-row UPDATE (PAN-1108). Parse the trailing
        # `SELECT changes();` count; a missing/0 count means the selector
        # matched no row → the value was NOT written, so we must NOT report ok.
        changed = None
        for line in reversed((result.stdout or "").splitlines()):
            line = line.strip()
            if line.isdigit():
                changed = int(line)
                break
        if changed is None:
            raise RuntimeError(
                f"sqlite_field UPDATE could not confirm rows changed (no "
                f"changes() count in output) for {target_label}; refusing to "
                f"report ok — verify sqlite3 ran the SELECT changes()"
            )
        if changed == 0:
            raise RuntimeError(
                f"sqlite_field UPDATE matched 0 rows for {target_label}: "
                f"selector {consumer.sqlite_key_column}="
                f"{consumer.sqlite_key_value!r} found no row — value NOT "
                f"written (row missing or moved post-migration; PAN-1108)"
            )

        # Best-effort restart commands. Errors here are non-fatal — the
        # UPDATE succeeded; operator can restart by hand if needed.
        for cmd in consumer.restart or []:
            r2 = subprocess.run(
                ssh_cmd[:-1] + [cmd],
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            if r2.returncode != 0:
                # Don't raise — surface in target_label suffix.
                target_label += f" (restart-failed: rc={r2.returncode})"
                break

        return "ok", target_label
