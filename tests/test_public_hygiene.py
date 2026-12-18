# SPDX-License-Identifier: Apache-2.0
"""Ensure public package & documentation surfaces contain zero private homelab identifiers."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = re.compile(
    r"pandaops\.dev|d8vee|192\.168\.0\.|100\.109\.|dreamfyre|artemis|falcon-chromatic"
)

CHECKED_PATHS = (
    "pyproject.toml",
    "README.md",
    "CHANGELOG.md",
    "NOTICE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "tools/phonebook",
    "tools/rotator/secret_rotator",
    "tools/leakguard",
    "docs",
    "skills",
    "examples",
)


def test_zero_private_homelab_identifiers_on_public_surfaces():
    hits: list[str] = []
    for rel in CHECKED_PATHS:
        target = ROOT / rel
        paths = [target] if target.is_file() else sorted(target.rglob("*"))
        for p in paths:
            if not p.is_file():
                continue
            if any(part in p.parts for part in ("tests", "__pycache__", "build")):
                continue
            if p.name.startswith("test_") or p.name == "PUBLIC_RELEASE_CHECKLIST.md":
                continue
            text = p.read_text(errors="ignore")
            for idx, line in enumerate(text.splitlines(), 1):
                if FORBIDDEN.search(line):
                    hits.append(f"{p.relative_to(ROOT)}:{idx}: {line.strip()}")
    assert not hits, "Private homelab identifiers found on public surfaces:\n" + "\n".join(hits)
