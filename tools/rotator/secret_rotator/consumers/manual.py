"""Manual consumer — print instructions, never echo the secret value.

Used for UI-only consumers (n8n credential paste, BotFather, etc.). The
operator sees the instruction URL; the value flows through clipboard or
rbw (NEVER the rotator's stdout).
"""
from __future__ import annotations

from secret_rotator.schema import Consumer


class ManualConsumer:
    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> tuple[str, str]:
        target_label = consumer.instructions_url or "manual:no-url"
        # Caller (engine) prints the instruction to stderr — never the value.
        return "skipped", target_label
