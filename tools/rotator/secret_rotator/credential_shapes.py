"""Back-compat shim. The implementation moved to :mod:`leakguard.credential_shapes`.

Kept for the two value-free gates that imported it from here:
``tests/test_manifest_value_free.py`` and ``tests/test_allowlisted_trees_value_free.py``.

Those two gates are exactly what this module's docstring says it exists to
unify — "one definition, two callers" — so leaving a second copy here would
reintroduce the drift it was written to kill, inside the same repository. A
re-export keeps them unified.

``leakguard`` is a hard dependency in pyproject.toml. Delete this shim once
both gates import from ``leakguard`` directly.
"""

from leakguard.credential_shapes import (  # noqa: F401
    CREDENTIAL_SHAPES,
    CREDENTIAL_SHAPES_BY_LINE,
    find_credential_shapes,
)

__all__ = ["CREDENTIAL_SHAPES", "CREDENTIAL_SHAPES_BY_LINE", "find_credential_shapes"]
