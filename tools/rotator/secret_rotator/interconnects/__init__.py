# SPDX-License-Identifier: Apache-2.0
"""Value-free multi-host generation metadata & CAS state interconnect plugins.

Built-in defaults:
  - `local`: SQLite WAL store (~/.local/state/phonebook/state.db)
  - `sops`: per-secret value-free JSON ledger (.rotator/ledger/<secret>.json)
  - `vaultwarden`: value-free metadata notes in Vaultwarden via `rbw`

External interconnects register under entry-point group `phonebook.interconnects`.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Protocol


@dataclass
class GenerationRecord:
    """Value-free generation metadata for multi-host coordination."""

    secret_name: str
    generation: int = 0
    key_id: str | None = None
    lease_owner: str | None = None
    lease_until: str | None = None
    rotated_at: str | None = None
    host_acks: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "GenerationRecord":
        return cls(
            secret_name=str(data["secret_name"]),
            generation=int(data.get("generation", 0)),
            key_id=data.get("key_id"),
            lease_owner=data.get("lease_owner"),
            lease_until=data.get("lease_until"),
            rotated_at=data.get("rotated_at"),
            host_acks={str(k): int(v) for k, v in (data.get("host_acks") or {}).items()},
        )


class StateInterconnect(Protocol):
    """Protocol for value-free multi-host generation metadata stores."""

    name: str

    def read_meta(self, secret_name: str) -> GenerationRecord | None:
        ...

    def cas_update(self, secret_name: str, expected_gen: int, record: GenerationRecord) -> bool:
        ...

    def ack_host(self, secret_name: str, host: str, generation: int) -> GenerationRecord:
        ...


def get_interconnect(name: str, *, repo_root: Path | None = None) -> StateInterconnect:
    if name == "local":
        from secret_rotator.interconnects.local import LocalSqliteInterconnect

        return LocalSqliteInterconnect()
    if name == "sops":
        from secret_rotator.interconnects.sops import SopsInterconnect

        return SopsInterconnect(repo_root or Path.cwd())
    if name == "vaultwarden":
        from secret_rotator.interconnects.vaultwarden import VaultwardenInterconnect

        return VaultwardenInterconnect()
    for ep in metadata.entry_points(group="phonebook.interconnects"):
        if ep.name == name:
            cls = ep.load()
            return cls()
    raise KeyError(f"Unknown phonebook interconnect: {name!r}")
