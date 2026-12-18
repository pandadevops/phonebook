# SPDX-License-Identifier: Apache-2.0
"""SOPS + age encrypted YAML backend."""
from __future__ import annotations

import shutil
import subprocess

from phonebook._platform import sanitize_secret_stdin
from phonebook.backends import ProbeStatus


class SopsBackend:
    name = "sops"

    def probe(self) -> ProbeStatus:
        if not shutil.which("sops"):
            return ProbeStatus(available=False, unlocked=False, detail="sops binary not on PATH")
        return ProbeStatus(available=True, unlocked=True, detail="sops available")

    def read_value(self, ref: str, *, key: str | None = None) -> str:
        path = ref[len("sops://"):] if ref.startswith("sops://") else ref
        if "#" in path and key is None:
            path, key = path.split("#", 1)
        if not key:
            raise ValueError("sops backend requires a key name")
        r = subprocess.run(
            ["sops", "--extract", f'["{key}"]', "--decrypt", path],
            capture_output=True,
            text=True,
            check=True,
            timeout=30.0,
        )
        return sanitize_secret_stdin(r.stdout)
