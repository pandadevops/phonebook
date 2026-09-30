"""LocalProvider tests."""
from __future__ import annotations

import re

import pytest

from secret_rotator.providers.local import LocalProvider
from secret_rotator.schema import Provider


@pytest.fixture
def provider() -> LocalProvider:
    return LocalProvider()


@pytest.mark.parametrize("charset,length,pattern", [
    ("alphanum", 32, r"^[A-Za-z0-9]{32}$"),
    ("hex", 40, r"^[0-9a-f]{40}$"),
    ("base64", 32, r"^[A-Za-z0-9_\-]{32}$"),
])
def test_charset_and_length(provider: LocalProvider, charset, length, pattern):
    p = Provider(kind="local", length=length, charset=charset)
    value, key_id = provider.create_new_value(p)
    assert len(value) == length
    assert re.match(pattern, value), f"value {value!r} doesn't match {pattern}"
    assert key_id.startswith("local-")


def test_short_length_rejected(provider: LocalProvider):
    p = Provider(kind="local", length=4, charset="base64")
    with pytest.raises(ValueError, match="≥8"):
        provider.create_new_value(p)


def test_unique_values(provider: LocalProvider):
    p = Provider(kind="local", length=32, charset="base64")
    v1, _ = provider.create_new_value(p)
    v2, _ = provider.create_new_value(p)
    assert v1 != v2


def test_unique_key_ids(provider: LocalProvider):
    p = Provider(kind="local", length=32, charset="base64")
    _, k1 = provider.create_new_value(p)
    _, k2 = provider.create_new_value(p)
    assert k1 != k2


def test_revoke_old_is_noop(provider: LocalProvider):
    p = Provider(kind="local", length=32, charset="base64")
    # Should not raise, returns None.
    assert provider.revoke_old(p, "anything") is None
    assert provider.revoke_old(p, None) is None


def test_unsupported_charset(provider: LocalProvider):
    p = Provider(kind="local", length=32, charset="base64")
    p.charset = "nonsense"  # bypass pydantic for this test
    with pytest.raises(ValueError, match="charset"):
        provider.create_new_value(p)
