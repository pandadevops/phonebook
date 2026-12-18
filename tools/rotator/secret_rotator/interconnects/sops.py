# SPDX-License-Identifier: Apache-2.0
"""Per-secret value-free Git/SOPS ledger interconnect (zero merge conflicts)."""
from __future__ import annotations

import json
from pathlib import Path

from leakguard.redact import redact
from phonebook._platform import acquire_file_lock
from secret_rotator.interconnects import GenerationRecord


class SopsInterconnect:
    name = "sops"

    def __init__(self, repo_root: Path) -> None:
        self.ledger_dir = repo_root / ".rotator" / "ledger"

    def _record_path(self, secret_name: str) -> Path:
        safe_name = secret_name.replace("/", "_")
        return self.ledger_dir / f"{safe_name}.json"

    def read_meta(self, secret_name: str) -> GenerationRecord | None:
        p = self._record_path(secret_name)
        if not p.is_file():
            return None
        return GenerationRecord.from_dict(json.loads(p.read_text()))

    def cas_update(self, secret_name: str, expected_gen: int, record: GenerationRecord) -> bool:
        self.ledger_dir.mkdir(parents=True, exist_ok=True)
        p = self._record_path(secret_name)
        lock = self.ledger_dir / f".{p.stem}.lock"
        with acquire_file_lock(lock, timeout_sec=5.0):
            cur = self.read_meta(secret_name)
            cur_gen = cur.generation if cur else 0
            if cur_gen != expected_gen:
                return False
            payload = redact(json.dumps(record.to_dict(), indent=2, sort_keys=True)) + "\n"
            tmp = p.with_suffix(".json.tmp")
            tmp.write_text(payload)
            tmp.replace(p)
            return True

    def ack_host(self, secret_name: str, host: str, generation: int) -> GenerationRecord:
        self.ledger_dir.mkdir(parents=True, exist_ok=True)
        p = self._record_path(secret_name)
        lock = self.ledger_dir / f".{p.stem}.lock"
        with acquire_file_lock(lock, timeout_sec=5.0):
            cur = self.read_meta(secret_name) or GenerationRecord(
                secret_name=secret_name, generation=generation
            )
            cur.host_acks[host] = max(cur.host_acks.get(host, 0), generation)
            if cur.generation < generation:
                cur.generation = generation
            payload = redact(json.dumps(cur.to_dict(), indent=2, sort_keys=True)) + "\n"
            tmp = p.with_suffix(".json.tmp")
            tmp.write_text(payload)
            tmp.replace(p)
            return cur
