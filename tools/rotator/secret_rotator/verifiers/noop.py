"""No-op verifier — used when consumer has no `verify` block.

Safe default for local secrets where the consumer write itself proves
the value landed (sops decrypt round-trip is implicit).
"""
from __future__ import annotations

from secret_rotator.schema import Verify


class NoopVerifier:
    def check(self, verify: Verify | None, new_value: str | None = None) -> tuple[str, str | None]:
        return "skipped", None
