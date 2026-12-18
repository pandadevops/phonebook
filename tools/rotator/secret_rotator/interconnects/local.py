# SPDX-License-Identifier: Apache-2.0
"""Local SQLite WAL state interconnect (single-host default)."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from phonebook._platform import state_dir
from secret_rotator.interconnects import GenerationRecord


class LocalSqliteInterconnect:
    name = "local"

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or (state_dir("phonebook") / "state.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS generation_state (
                    secret_name TEXT PRIMARY KEY,
                    generation INTEGER NOT NULL,
                    key_id TEXT,
                    lease_owner TEXT,
                    lease_until TEXT,
                    rotated_at TEXT,
                    host_acks_json TEXT NOT NULL
                )
                """
            )

    def read_meta(self, secret_name: str) -> GenerationRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT secret_name, generation, key_id, lease_owner, lease_until, rotated_at, host_acks_json "
                "FROM generation_state WHERE secret_name = ?",
                (secret_name,),
            ).fetchone()
        if not row:
            return None
        return GenerationRecord(
            secret_name=row[0],
            generation=int(row[1]),
            key_id=row[2],
            lease_owner=row[3],
            lease_until=row[4],
            rotated_at=row[5],
            host_acks={str(k): int(v) for k, v in json.loads(row[6] or "{}").items()},
        )

    def cas_update(self, secret_name: str, expected_gen: int, record: GenerationRecord) -> bool:
        acks_json = json.dumps(record.host_acks, sort_keys=True)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT generation FROM generation_state WHERE secret_name = ?",
                (secret_name,),
            ).fetchone()
            cur_gen = int(row[0]) if row else 0
            if cur_gen != expected_gen:
                conn.rollback()
                return False
            conn.execute(
                """
                INSERT INTO generation_state (secret_name, generation, key_id, lease_owner, lease_until, rotated_at, host_acks_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(secret_name) DO UPDATE SET
                    generation = excluded.generation,
                    key_id = excluded.key_id,
                    lease_owner = excluded.lease_owner,
                    lease_until = excluded.lease_until,
                    rotated_at = excluded.rotated_at,
                    host_acks_json = excluded.host_acks_json
                """,
                (
                    secret_name,
                    record.generation,
                    record.key_id,
                    record.lease_owner,
                    record.lease_until,
                    record.rotated_at,
                    acks_json,
                ),
            )
            conn.commit()
            return True

    def ack_host(self, secret_name: str, host: str, generation: int) -> GenerationRecord:
        cur = self.read_meta(secret_name) or GenerationRecord(secret_name=secret_name, generation=generation)
        cur.host_acks[host] = max(cur.host_acks.get(host, 0), generation)
        if cur.generation < generation:
            cur.generation = generation
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO generation_state (secret_name, generation, key_id, lease_owner, lease_until, rotated_at, host_acks_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(secret_name) DO UPDATE SET
                    generation = excluded.generation,
                    host_acks_json = excluded.host_acks_json
                """,
                (
                    secret_name,
                    cur.generation,
                    cur.key_id,
                    cur.lease_owner,
                    cur.lease_until,
                    cur.rotated_at,
                    json.dumps(cur.host_acks, sort_keys=True),
                ),
            )
            conn.commit()
        return cur
