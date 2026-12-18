# SPDX-License-Identifier: Apache-2.0
"""Pluggable secret-backend protocol and entry-point discovery.

Built-in defaults are Vaultwarden/Bitwarden (`rbw`) and SOPS (`sops`).
External backends register under entry-point group `phonebook.backends`.
"""
from __future__ import annotations

from dataclasses import dataclass
from importlib import metadata
from typing import Protocol


@dataclass(frozen=True)
class ProbeStatus:
    """Value-free backend health/presence check."""

    available: bool
    unlocked: bool
    detail: str = ""


class SecretBackend(Protocol):
    """Protocol implemented by phonebook secret-reader/writer plugins."""

    name: str

    def probe(self) -> ProbeStatus:
        """Check whether the backend binary/session is reachable without reading secrets."""
        ...

    def read_value(self, ref: str, *, key: str | None = None) -> str:
        """Read a secret value by backend-specific reference. Never log or print."""
        ...


def get_backend(name: str) -> SecretBackend:
    """Resolve a built-in or entry-point-registered SecretBackend by format/scheme name."""
    if name == "rbw":
        from phonebook.backends.rbw import RbwBackend

        return RbwBackend()
    if name == "sops":
        from phonebook.backends.sops import SopsBackend

        return SopsBackend()
    for ep in metadata.entry_points(group="phonebook.backends"):
        if ep.name == name:
            cls = ep.load()
            return cls()
    raise KeyError(f"Unknown phonebook backend: {name!r}")


def list_backends() -> list[str]:
    """Return available backend names (built-in defaults + installed plugins)."""
    names = ["rbw", "sops"]
    for ep in metadata.entry_points(group="phonebook.backends"):
        if ep.name not in names:
            names.append(ep.name)
    return names
