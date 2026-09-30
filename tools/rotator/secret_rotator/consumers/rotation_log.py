"""rotation_log consumer — append structured md block to rotation events log (PAN-481).

Default template inserts a block immediately after the leading `---` separator
in `docs/security/rotation-events.md` (or any markdown file declared in
consumer.log_file).

Block format:

    ## YYYY-MM-DD — <secret-name> rotated

    - **Provider:** <kind> (key_id=<id>)
    - **Consumers:** N attempted, M ok, K failed
    - **Verifier:** <kind> (status=<ok|fail>)
    - **Actor:** <user@host>
    - **Status:** rotated <ISO>

The rotated value is NEVER written. Only key_id (the non-secret label
provided by the provider — e.g. `tg-bot-1689428206`) is recorded.

Dry-run prints the block to stdout without writing.
"""
from __future__ import annotations

import datetime as _dt
import getpass
import os
import socket
from pathlib import Path
from typing import Any, Tuple

from secret_rotator.schema import Consumer


_DEFAULT_INSERT_AFTER = "---\n"


def render_default_block(
    secret_name: str,
    provider_kind: str,
    key_id: str | None,
    consumers_attempted: int,
    consumers_ok: int,
    consumers_failed: int,
    verifier_kind: str | None,
    verifier_status: str | None,
    actor: str | None = None,
) -> str:
    actor = actor or f"{getpass.getuser()}@{socket.gethostname()}"
    iso = _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    date = iso[:10]
    return (
        f"\n## {date} — {secret_name} rotated\n\n"
        f"- **Provider:** {provider_kind}"
        + (f" (key_id={key_id})" if key_id else "")
        + "\n"
        f"- **Consumers:** {consumers_attempted} attempted, "
        f"{consumers_ok} ok, {consumers_failed} failed\n"
        + (
            f"- **Verifier:** {verifier_kind}"
            + (f" (status={verifier_status})" if verifier_status else " (status=pending)")
            + "\n"
            if verifier_kind
            else ""
        )
        + f"- **Actor:** {actor}\n"
        f"- **Status:** rotated {iso}\n\n---\n"
    )


class RotationLogConsumer:
    """Append-only consumer. Writes a block describing the rotation run.

    Caller passes context via consumer.metadata-style fields packed into
    new_value? No — instead we accept a side-channel via ROTATOR_LOG_CONTEXT
    env (JSON) when called from engine. For dry-run / standalone, falls back
    to minimal block with secret_name only.
    """

    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> Tuple[str, str]:
        if not consumer.log_file:
            return "fail", "rotation_log consumer requires consumer.log_file"
        if consumer.log_template != "default":
            return "fail", f"log_template={consumer.log_template!r} not implemented (use 'default')"

        ctx = self._load_context()
        block = render_default_block(
            secret_name=ctx.get("secret_name", "(unknown)"),
            provider_kind=ctx.get("provider_kind", "(unknown)"),
            key_id=ctx.get("key_id"),
            consumers_attempted=int(ctx.get("consumers_attempted", 0)),
            consumers_ok=int(ctx.get("consumers_ok", 0)),
            consumers_failed=int(ctx.get("consumers_failed", 0)),
            verifier_kind=ctx.get("verifier_kind"),
            verifier_status=ctx.get("verifier_status"),
            actor=ctx.get("actor"),
        )

        target_label = f"file://{consumer.log_file}"

        if dry_run:
            return "skipped", f"dry-run: would append block to {target_label}\n{block}"

        path = Path(consumer.log_file)
        if not path.is_absolute():
            # PAN-499: resolve a relative log_file against the repo root (manifest
            # dir, exported by the engine as ROTATOR_REPO_ROOT) rather than the
            # process cwd. Running `secret-rotate` from tools/rotator/ used to
            # look for tools/rotator/docs/security/rotation-events.md and fail.
            repo_root = os.environ.get("ROTATOR_REPO_ROOT")
            if repo_root:
                path = Path(repo_root) / path
        if not path.exists():
            return "fail", f"log file does not exist: {path}"
        try:
            current = path.read_text()
            # Insert after first `---\n` separator. If absent, prepend.
            idx = current.find(_DEFAULT_INSERT_AFTER)
            if idx == -1:
                new_content = block.lstrip() + current
            else:
                head_end = idx + len(_DEFAULT_INSERT_AFTER)
                new_content = current[:head_end] + block + current[head_end:]
            path.write_text(new_content)
        except OSError as e:
            return "fail", f"write error: {e}"

        return "ok", target_label

    @staticmethod
    def _load_context() -> dict[str, Any]:
        raw = os.environ.get("ROTATOR_LOG_CONTEXT")
        if not raw:
            return {}
        try:
            import json
            return json.loads(raw)
        except (ValueError, TypeError):
            return {}
