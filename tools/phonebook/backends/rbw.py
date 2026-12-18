# SPDX-License-Identifier: Apache-2.0
"""Vaultwarden / Bitwarden CLI (`rbw`) backend."""
from __future__ import annotations

import shutil
import subprocess

from phonebook._platform import sanitize_secret_stdin
from phonebook.backends import ProbeStatus

_RBW_TIMEOUT = 30.0


class RbwBackend:
    name = "rbw"

    def probe(self) -> ProbeStatus:
        if not shutil.which("rbw"):
            return ProbeStatus(available=False, unlocked=False, detail="rbw binary not on PATH")
        try:
            r = subprocess.run(["rbw", "unlocked"], capture_output=True, text=True, timeout=5)
            return ProbeStatus(
                available=True,
                unlocked=(r.returncode == 0),
                detail="unlocked" if r.returncode == 0 else "locked (run `rbw unlock`)",
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ProbeStatus(available=True, unlocked=False, detail=type(exc).__name__)

    def read_value(self, ref: str, *, key: str | None = None) -> str:
        item = ref[len("rbw://"):] if ref.startswith("rbw://") else ref
        field = key or "password"
        try:
            r = subprocess.run(
                ["rbw", "get", "--field", field, item],
                capture_output=True,
                text=True,
                check=True,
                timeout=_RBW_TIMEOUT,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"rbw get did not finish within {_RBW_TIMEOUT:.0f}s — agent locked? run `rbw unlock`"
            ) from exc
        return sanitize_secret_stdin(r.stdout)
