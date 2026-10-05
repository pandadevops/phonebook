"""vw_entry consumer — update Vaultwarden item with rotated value (PAN-480).

Mac runtime:
  Uses `rbw` (https://github.com/doy/rbw). For password updates we
  **remove + add + readback** rather than `rbw edit` — per
  `feedback_rbw_edit_silent_noop`, `rbw edit` with EDITOR='cp /dev/stdin'
  silently no-ops on existing entries (rc=0, value unchanged). Sequence:
    1. probe existence via `rbw list`
    2. if exists → `rbw remove <item>`  (destructive but recoverable via readback fail-fast)
    3. `rbw add <item>` with stdin = new_value
    4. readback via `rbw get <item>`; compare to new_value; fail loudly on mismatch
  `rbw add` opens EDITOR for password entry; `cp /dev/stdin` reads our piped value
  (per `feedback_rbw_edit_stdin_pattern`).

Pi5 runtime:
  Uses `bw` headless (`reference_pi5_bw_setup`). Same stdin pattern.

Bridge runtime (PAN-474, future):
  Consumer marshalled over to the bridge process which has rbw env. This
  module is the marshalling target — it runs wherever rbw is available.

Dry-run:
  Prints the planned operation without executing.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from typing import Tuple

from secret_rotator.schema import Consumer


class VwEntryConsumer:
    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> Tuple[str, str]:
        if not consumer.vw_item_name:
            return "fail", "vw_entry consumer requires consumer.vw_item_name"
        if consumer.vw_field not in ("password", "notes"):
            # Custom fields not yet wired — would need rbw custom-field support.
            return "fail", f"vw_field={consumer.vw_field!r} not supported (password|notes only)"

        item = consumer.vw_item_name
        target_label = f"vw://{item}#{consumer.vw_field}"

        if dry_run:
            return "skipped", f"dry-run: would update {target_label}"

        bin_name = os.environ.get("ROTATOR_VW_BIN") or self._pick_binary()
        if bin_name is None:
            return "fail", "neither rbw nor bw on PATH (set ROTATOR_VW_BIN to override)"

        # Existing-entry path uses remove + add (NOT rbw edit — silent no-op per
        # feedback_rbw_edit_silent_noop). For first-mint we just add.
        env = os.environ.copy()
        env["EDITOR"] = "cp /dev/stdin"

        exists = self._entry_exists(bin_name, item, env)
        username: str | None = None
        old_value: str | None = None

        # remove+add must preserve metadata required by downstream consumers.
        # OCIR in particular stores the registry username alongside the auth
        # token. Capture both fields before the destructive remove so an add
        # failure can restore the original item in the same process.
        if exists and os.path.basename(bin_name) == "rbw":
            username_result = self._get_field(bin_name, item, "username", env)
            if username_result is None:
                return "fail", "cannot read existing Vaultwarden username; refusing remove"
            username = username_result or None
            old_value = self._get_field(bin_name, item, "password", env)
            if old_value is None:
                return "fail", "cannot read existing Vaultwarden password; refusing remove"

        if exists:
            try:
                rm_proc = subprocess.run(
                    [bin_name, "remove", item],
                    capture_output=True, text=True, env=env, timeout=30,
                )
            except subprocess.TimeoutExpired:
                return "fail", f"{bin_name} remove timed out"
            if rm_proc.returncode != 0:
                return "fail", f"{bin_name} remove exit {rm_proc.returncode}: {rm_proc.stderr.strip()[:200]}"

        if consumer.vw_field == "password":
            cmd = [bin_name, "add", item]
            if username:
                cmd.append(username)
        else:
            # Pre-existing concern: rbw add has no --notes flag. Notes-field
            # path is unreachable in current rotator usage; left as-is for now.
            cmd = [bin_name, "add", "--notes", item]

        try:
            proc = subprocess.run(
                cmd,
                input=new_value + "\n",
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return "fail", f"{bin_name} add timed out"
        if proc.returncode != 0:
            if exists:
                restored = self._restore_existing(
                    bin_name, item, username, old_value, env
                )
                suffix = "original restored" if restored else "ORIGINAL RESTORE FAILED"
                return "fail", (
                    f"VAULT WRITE FAILED — {suffix}: {bin_name} add exit "
                    f"{proc.returncode}: {proc.stderr.strip()[:200]}"
                )
            return "fail", f"{bin_name} add exit {proc.returncode}: {proc.stderr.strip()[:200]}"

        # Readback assert — only for password field (notes readback different shape).
        if consumer.vw_field == "password":
            try:
                got_proc = subprocess.run(
                    [bin_name, "get", item],
                    capture_output=True, text=True, env=env, timeout=15,
                )
            except subprocess.TimeoutExpired:
                return "fail", "readback timed out — vault state unverified"
            if got_proc.returncode != 0:
                return "fail", f"readback failed: {bin_name} get exit {got_proc.returncode}"
            if got_proc.stdout.rstrip("\n") != new_value:
                restored = False
                if exists:
                    # Remove the mismatched replacement, then restore the prior
                    # password+username captured before mutation.
                    subprocess.run(
                        [bin_name, "remove", item],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=30,
                    )
                    restored = self._restore_existing(
                        bin_name, item, username, old_value, env
                    )
                suffix = "original restored" if restored else "vault state unverified"
                return "fail", f"readback mismatch — {suffix}"

        return "ok", target_label

    def read_current(self, consumer: Consumer) -> str | None:
        """Return the current password in memory for provider identity probes."""
        if not consumer.vw_item_name or consumer.vw_field != "password":
            return None
        bin_name = os.environ.get("ROTATOR_VW_BIN") or self._pick_binary()
        if not bin_name:
            return None
        env = os.environ.copy()
        return self._get_field(bin_name, consumer.vw_item_name, "password", env)

    @staticmethod
    def _get_field(bin_name: str, item: str, field: str, env: dict) -> str | None:
        if os.path.basename(bin_name) != "rbw":
            return None
        cmd = [bin_name, "get", item]
        if field != "password":
            cmd = [bin_name, "get", "--field", field, item]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
            )
        except subprocess.TimeoutExpired:
            return None
        if result.returncode != 0:
            return None
        return result.stdout.rstrip("\n")

    @staticmethod
    def _restore_existing(
        bin_name: str,
        item: str,
        username: str | None,
        old_value: str | None,
        env: dict,
    ) -> bool:
        if old_value is None or os.path.basename(bin_name) != "rbw":
            return False
        cmd = [bin_name, "add", item]
        if username:
            cmd.append(username)
        try:
            result = subprocess.run(
                cmd,
                input=old_value + "\n",
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return False
        return result.returncode == 0

    @staticmethod
    def _entry_exists(bin_name: str, item: str, env: dict) -> bool:
        # rbw/bw list emit one name per line; field-selected to avoid any
        # secret material on stdout. Exact-match (not substring) to avoid
        # collisions with similarly-named items.
        #
        # Compare on BASENAME, not the full string: callers may pass an
        # absolute path (e.g. `/opt/homebrew/bin/rbw` from shutil.which) — a
        # raw `== "rbw"` check there falls through to the `bw --pretty` branch
        # and runs `rbw list --pretty` (a bw-only flag rbw rejects), making the
        # probe error out and silently report "absent". That fail-open misfire
        # caused a vault overwrite (PAN-896 mint incident 2026-05-29).
        if os.path.basename(bin_name) == "rbw":
            cmd = [bin_name, "list"]
        else:
            cmd = [bin_name, "list", "--pretty"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=15)
        except subprocess.TimeoutExpired:
            return False
        if r.returncode != 0:
            return False
        return any(line.strip() == item for line in r.stdout.splitlines())

    @staticmethod
    def _pick_binary() -> str | None:
        for b in ("rbw", "bw"):
            if shutil.which(b):
                return b
        return None
