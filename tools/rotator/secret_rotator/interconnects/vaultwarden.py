# SPDX-License-Identifier: Apache-2.0
"""Vaultwarden (`rbw`) value-free generation metadata interconnect."""
from __future__ import annotations

import json
import subprocess

from leakguard.redact import redact
from secret_rotator.interconnects import GenerationRecord

_META_PREFIX = "phonebook-meta:"


class VaultwardenInterconnect:
    name = "vaultwarden"

    def _item_name(self, secret_name: str) -> str:
        return f"{_META_PREFIX}{secret_name}"

    def read_meta(self, secret_name: str) -> GenerationRecord | None:
        item = self._item_name(secret_name)
        r = subprocess.run(
            ["rbw", "get", "--field", "notes", item],
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        if r.returncode != 0 or not r.stdout.strip():
            return None
        try:
            return GenerationRecord.from_dict(json.loads(r.stdout))
        except json.JSONDecodeError:
            return None

    def cas_update(self, secret_name: str, expected_gen: int, record: GenerationRecord) -> bool:
        cur = self.read_meta(secret_name)
        cur_gen = cur.generation if cur else 0
        if cur_gen != expected_gen:
            return False
        payload = redact(json.dumps(record.to_dict(), sort_keys=True))
        item = self._item_name(secret_name)
        # Remove-and-add avoids silent `rbw edit` no-ops while keeping notes-only metadata.
        subprocess.run(["rbw", "remove", item], capture_output=True, text=True, timeout=15.0)
        add = subprocess.run(
            ["rbw", "add", "--secure-note", "--no-edit", "--notes-file", "-", item],
            input=payload,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        return add.returncode == 0

    def ack_host(self, secret_name: str, host: str, generation: int) -> GenerationRecord:
        existing = self.read_meta(secret_name)
        prev_gen = existing.generation if existing else 0
        cur = existing or GenerationRecord(secret_name=secret_name, generation=generation)
        cur.host_acks[host] = max(cur.host_acks.get(host, 0), generation)
        if cur.generation < generation:
            cur.generation = generation
        self.cas_update(secret_name, prev_gen, cur)
        return cur
