# SPDX-License-Identifier: Apache-2.0
"""Manifest path resolution — explicit > PHONEBOOK_MANIFEST > cwd walk > XDG config."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

#: Filename of the manifest of record, relative to a checkout root.
MANIFEST_NAME = "secrets-manifest.yaml"

#: Relative location of the rotation log every secret must consume. Engine-side
#: gate: engine.py rejects any secret without a `rotation_log` consumer whose
#: `log_file` is set, so a newly onboarded entry that omits it is schema-valid but
#: unrotatable — the worst possible combination, because nothing complains until
#: someone schedules a rotation.
DEFAULT_LOG_FILE = "docs/security/rotation-events.md"


class ManifestNotFound(FileNotFoundError):
    """No `secrets-manifest.yaml` in the invocation directory, parents, or XDG config.

    Subclasses `FileNotFoundError` so the pre-existing `except FileNotFoundError`
    handlers in `cli.py` keep catching it.
    """


def find_manifest_path(explicit: Optional[Path] = None) -> Path:
    """Locate `secrets-manifest.yaml`.

    Order:
      1. Explicit `--manifest` path (wins whether or not it exists).
      2. `PHONEBOOK_MANIFEST` environment variable (if set).
      3. Upward walk from `cwd` looking for `secrets-manifest.yaml`.
      4. `${XDG_CONFIG_HOME:-~/.config}/phonebook/secrets-manifest.yaml` if present.
    """
    if explicit is not None:
        return Path(explicit)
    env_override = os.environ.get("PHONEBOOK_MANIFEST")
    if env_override:
        return Path(env_override).expanduser()
    cur = Path.cwd().resolve()
    for parent in [cur, *cur.parents]:
        candidate = parent / MANIFEST_NAME
        if candidate.exists():
            return candidate
    xdg_cfg = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")).expanduser()
    xdg_candidate = xdg_cfg / "phonebook" / MANIFEST_NAME
    if xdg_candidate.exists():
        return xdg_candidate
    raise ManifestNotFound(
        f"{MANIFEST_NAME} not found in {cur}, any parent, or {xdg_candidate}. "
        "Run from a manifest checkout, set PHONEBOOK_MANIFEST, or pass --manifest."
    )


__all__ = [
    "DEFAULT_LOG_FILE",
    "MANIFEST_NAME",
    "ManifestNotFound",
    "find_manifest_path",
]
