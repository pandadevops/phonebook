"""Public shape-detector surfaces must keep matched material value-free."""
from __future__ import annotations

from secret_rotator.credential_shapes import (
    detect_credential_shape_hits,
    find_credential_shapes,
)


def test_rotator_compatibility_facade_exports_value_free_metadata():
    """The rotator facade exposes metadata while retaining its historical raw API."""
    token = "glpat-" + "ABCDEFGHIJKLMNOPQRST"
    text = f"before {token} after"

    raw_hits = find_credential_shapes(text)
    safe_hits = detect_credential_shape_hits(text)

    assert [(label, len(value)) for label, value in raw_hits] == [
        (label, length) for label, _offset, length in safe_hits
    ]
    assert [text[offset : offset + length] for _, offset, length in safe_hits] == [
        value for _, value in raw_hits
    ]
    assert token not in repr(safe_hits)
    assert all(isinstance(offset, int) and isinstance(length, int) for _, offset, length in safe_hits)


def test_rotator_metadata_facade_preserves_placeholder_filtering():
    assert detect_credential_shape_hits("postgresql://user:{value}@host/db") == []
