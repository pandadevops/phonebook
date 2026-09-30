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
                return "fail", f"VAULT WRITE FAILED — entry removed but add failed: {bin_name} add exit {proc.returncode}: {proc.stderr.strip()[:200]}"
            return "fail", f"{bin_name} add exit {proc.returncode}: {proc.stderr.strip()[:200]}"

        # Readback assert — only for password field (notes readback different shape).
        if consumer.vw_field == "password":
            try:
                got_proc = subprocess.run(
                    [bin_name, "get", item],
                    capture_output=True, text=True, env=env, timeout=15,
                )
            except subprocess.TimeoutExpired:
                return "fail", f"readback timed out — vault state unverified"
            if got_proc.returncode != 0:
                return "fail", f"readback failed: {bin_name} get exit {got_proc.returncode}"
            if got_proc.stdout.rstrip("\n") != new_value:
                return "fail", "readback mismatch — vault write may be corrupted"

        return "ok", target_label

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
