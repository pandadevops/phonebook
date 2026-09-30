"""Repo-anchored path resolution — one definition, two callers.

`cli.py` and `manifest_manager.py` both need to locate `secrets-manifest.yaml`.
Each carried its own copy of the same upward walk, which is the drift shape this
repo keeps paying for: two authoritative-looking copies of one rule, free to
diverge, with no test that notices when they do. `manifest_manager` cannot import
from `cli` (cli imports `manifest_app` from `manifest_manager`), so the shared
home has to be a neutral module rather than a re-export.

The walk is deliberately per-checkout, not per-repo: a linked git worktree keeps
its own `secrets-manifest.yaml` at its own root, and a rotation run inside one
must read that copy, not the main checkout's.
"""
from __future__ import annotations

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
    """No `secrets-manifest.yaml` in the invocation directory or any parent.

    Subclasses `FileNotFoundError` so the pre-existing `except FileNotFoundError`
    handlers in `cli.py` keep catching it.
    """


def find_manifest_path(explicit: Optional[Path] = None) -> Path:
    """Locate `secrets-manifest.yaml`.

    An explicit path always wins, and it wins *whether or not it exists* — the
    walk must never quietly substitute a different checkout's manifest for the
    one the caller named and misspelled. Existence is the caller's check to make,
    so that the error names the file that was actually asked for.
    """
    if explicit is not None:
        return Path(explicit)
    cur = Path.cwd().resolve()
    for parent in [cur, *cur.parents]:
        candidate = parent / MANIFEST_NAME
        if candidate.exists():
            return candidate
    raise ManifestNotFound(
        f"{MANIFEST_NAME} not found in {cur} or any parent. "
        "Run from an infra-manager checkout, or pass --manifest."
    )


__all__ = [
    "DEFAULT_LOG_FILE",
    "MANIFEST_NAME",
    "ManifestNotFound",
    "find_manifest_path",
]
