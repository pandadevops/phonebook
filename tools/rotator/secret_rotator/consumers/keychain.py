"""macOS Keychain consumer — write a secret into login.keychain-db.

Calls `security add-internet-password -U -s <service> -a <account> -w <value>`
(or `add-generic-password` when `keychain_kind: generic` is set). The `-U`
flag updates an existing item or creates a new one if absent.

Schema fields:
  consumer.keychain_service   service name (e.g. `gitlab.pandaops.dev`)
  consumer.keychain_account   account name (e.g. `d8vee`)
  consumer.keychain_kind      "internet" (default) | "generic"
  consumer.keychain_label     optional human label

**Security note (v1 limitation):**
macOS `security` CLI accepts the password via `-w <value>` argv. There is
no stdin mode. The value is therefore visible in `ps` output for the brief
window the subprocess runs (typically <50ms). On a single-user Mac under
WARP this is acceptable; on a shared host, switch to the `keyring` Python
library (uses Security.framework via ctypes — no argv exposure).
Tracked: future upgrade once a keyring-backed consumer ships.

**Why delete-then-add instead of `-U`:**
The `-U` (update) flag on `security add-*-password` only matches existing
items when ALL specified attributes match. Existing items often have
optional attributes (e.g. `-r htps` protocol, `-l label`) that we didn't
set. Result: `-U` fails to find a match, tries to add new, returns
rc=45 "The specified item already exists in the keychain."
We avoid the trap by deleting any matching service+account row first,
then adding fresh. Delete-not-found is benign (rc=44) and ignored.

Mac-only. Raises RuntimeError on non-Darwin platforms.
"""
from __future__ import annotations

import logging
import platform
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.keychain")


class KeychainConsumer:
    def read_current(self, consumer: Consumer) -> str | None:
        """Return the current Keychain value or None if absent / unreadable.

        Used by engine pre-flight to capture old_key_id before rotation.
        Returns None on any failure path (item not found, permission, wrong
        platform) — caller treats None as "no old key to revoke."
        """
        if not consumer.keychain_service or not consumer.keychain_account:
            return None
        if platform.system() != "Darwin":
            return None
        kind = (consumer.keychain_kind or "internet").lower()
        cmd_kind = "find-internet-password" if kind == "internet" else "find-generic-password"
        result = subprocess.run(
            [
                "security", cmd_kind,
                "-s", consumer.keychain_service,
                "-a", consumer.keychain_account,
                "-w",
            ],
            capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            return None
        return result.stdout.strip() or None

    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> tuple[str, str]:
        if not consumer.keychain_service or not consumer.keychain_account:
            raise ValueError(
                "keychain consumer requires keychain_service + keychain_account"
            )
        if not new_value:
            raise ValueError("keychain consumer refuses empty value")
        if platform.system() != "Darwin":
            raise RuntimeError(
                f"keychain consumer is Mac-only (current platform: {platform.system()})"
            )

        kind = (consumer.keychain_kind or "internet").lower()
        if kind not in ("internet", "generic"):
            raise ValueError(f"keychain_kind must be 'internet' or 'generic', got {kind!r}")
        cmd_kind = "add-internet-password" if kind == "internet" else "add-generic-password"

        target_label = (
            f"keychain:{kind}:{consumer.keychain_service}:{consumer.keychain_account}"
        )
        if dry_run:
            return "skipped", target_label

        # Delete-then-add upsert. `-U` is unreliable when existing item has
        # extra attributes (protocol, label) we don't specify. rc=44 = not
        # found, treat as benign.
        delete_kind = "delete-internet-password" if kind == "internet" else "delete-generic-password"
        del_argv = [
            "security", delete_kind,
            "-s", consumer.keychain_service,
            "-a", consumer.keychain_account,
        ]
        del_result = subprocess.run(del_argv, capture_output=True, text=True, check=False)
        if del_result.returncode not in (0, 44):
            raise RuntimeError(
                f"security {delete_kind} failed (rc={del_result.returncode}): "
                f"{del_result.stderr.strip()[:200]}"
            )

        argv = [
            "security", cmd_kind,
            "-s", consumer.keychain_service,
            "-a", consumer.keychain_account,
            "-w", new_value,
        ]
        if consumer.keychain_label:
            argv += ["-l", consumer.keychain_label]

        # capture_output=True keeps stdout/stderr off the parent — the
        # remaining exposure window is the subprocess argv visible to `ps`.
        result = subprocess.run(argv, capture_output=True, text=True, check=False)
        if result.returncode != 0:
            # security CLI does NOT echo the password on error. stderr is safe.
            raise RuntimeError(
                f"security {cmd_kind} failed (rc={result.returncode}): "
                f"{result.stderr.strip()[:200]}"
            )
        log.info("keychain %s ok: %s", kind, target_label)
        return "ok", target_label
