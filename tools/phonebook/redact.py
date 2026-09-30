"""Back-compat shim. The implementation moved to :mod:`leakguard`.

``redact`` is the lowest layer of this stack — stdlib-only, imported by
everything above it, and vendored as a file by ``pandadevops/claude-config``.
It used to live *here*, inside the middle package, which inverted the layering:
the rotator reached down into phonebook for it, while leakguard's own sibling
``credential_shapes`` sat even lower. Moving it to ``leakguard.redact`` removes
that inversion.

This module re-exports rather than copies, on purpose. A transitional duplicate
would be exactly the "two authoritative-looking copies of one rule, free to
diverge" shape that ``leakguard/credential_shapes.py`` was written to eliminate —
and it would be the highest-consequence copy in the repo, since a drifting
redaction pattern means a value reaching a log.

Kept until slice 2 lands the rotator importing ``leakguard.redact`` directly.
Delete it then, not before. See ``docs/architecture/migration-plan.md``.
"""

from leakguard.redact import (  # noqa: F401
    REDACT_PATTERNS,
    detect_hits,
    redact,
)

__all__ = ["REDACT_PATTERNS", "detect_hits", "redact"]
