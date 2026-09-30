"""Local-generated random-value provider.

Generates cryptographically-strong random values per `provider.charset` +
`provider.length`. No SaaS interaction — the rotator itself owns the value
material.

Revoke is a no-op for local: the consumer overwrite (e.g. sops update) IS
the revoke, since no external system holds the old value.
"""
from __future__ import annotations

import base64
import secrets
import string
import uuid

from secret_rotator.schema import Provider


class LocalProvider:
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        length = provider.length
        charset = provider.charset
        if length < 8:
            raise ValueError(f"length must be ≥8, got {length}")

        if charset == "alphanum":
            alphabet = string.ascii_letters + string.digits
            value = "".join(secrets.choice(alphabet) for _ in range(length))
        elif charset == "ascii":
            alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}"
            value = "".join(secrets.choice(alphabet) for _ in range(length))
        elif charset == "hex":
            value = secrets.token_hex(length // 2 + 1)[:length]
        elif charset == "base64":
            n = (length * 3) // 4 + 1
            value = base64.urlsafe_b64encode(secrets.token_bytes(n)).decode("ascii").rstrip("=")[:length]
        else:
            raise ValueError(f"unsupported charset: {charset}")

        key_id = f"local-{uuid.uuid4().hex[:8]}"
        return value, key_id

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        return None
