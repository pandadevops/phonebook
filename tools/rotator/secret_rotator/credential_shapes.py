"""Back-compat exports for :mod:`leakguard.credential_shapes`.

The implementation and the single credential-shape registry live in leakguard;
this module is a compatibility seam for rotator callers and tests. Reporting code
must prefer :func:`detect_credential_shape_hits`, which returns metadata only.
"""

from leakguard.credential_shapes import (  # noqa: F401
    CREDENTIAL_SHAPES,
    CREDENTIAL_SHAPES_BY_LINE,
    detect_credential_shape_hits,
    find_credential_shapes,
)

__all__ = [
    "CREDENTIAL_SHAPES",
    "CREDENTIAL_SHAPES_BY_LINE",
    "detect_credential_shape_hits",
    "find_credential_shapes",
]
