"""omada_password consumer — PATCH an Omada controller user's password (PAN-901).

Distributes a rotated password to the Omada controller via its API. Logs in as an
ADMIN service account (read from a vault item), finds the TARGET user, and PATCHes
the new password.

ORDERING INVARIANT (vault-before-push): this consumer MUST appear AFTER a vw_entry
consumer in the secret's consumers[]. The engine distributes consumers in order, so
vw_entry writes the new value to the vault SoT first; only then does this consumer
push to Omada. A failure here therefore leaves vault-new / Omada-old — the target
account still works with its OLD password (Omada unchanged), and vault is fixable
from history. Never a lockout. (Single-valued passwords make a half-rotation a
lockout otherwise — see rotation-events.md 2026-05-29, PAN-896 incident.)

v1 scope (PAN-901): rotate omada-svc-readonly using omada-svc-admin as the API auth
(admin-rotates-other — the auth cred is a SEPARATE vault item, untouched by this
rotation, so recovery is always possible). Self-rotation of the admin account is
deliberately out of scope.

Auth credential is read via rbw from omada_admin_key_ref (vw://<item>). Never logged.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from typing import Tuple

from secret_rotator.omada_api import OmadaClient, OmadaError
from secret_rotator.schema import Consumer


def _rbw_get(item: str) -> str | None:
    """Read a vault item's password via rbw. None on any failure."""
    if shutil.which("rbw") is None and os.environ.get("ROTATOR_VW_BIN") is None:
        return None
    binary = os.environ.get("ROTATOR_VW_BIN") or "rbw"
    out = subprocess.run([binary, "get", item], capture_output=True, text=True, check=False)
    if out.returncode != 0:
        return None
    val = out.stdout.strip()
    return val or None


class OmadaPasswordConsumer:
    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> Tuple[str, str]:
        base = consumer.omada_base_url
        target = consumer.omada_target_user
        admin_ref = consumer.omada_admin_key_ref
        if not (base and target and admin_ref):
            return "fail", "omada_password requires omada_base_url + omada_target_user + omada_admin_key_ref"
        if not admin_ref.startswith("vw://"):
            return "fail", f"omada_admin_key_ref must be vw://<item> (got {admin_ref!r})"

        label = f"omada://{target}@{base}"
        if dry_run:
            return "skipped", f"dry-run: would PATCH password for {target} via {admin_ref}"

        admin_item = admin_ref[len("vw://"):]
        admin_user = admin_item  # svc-account vault item name == Omada username (per PAN-899 convention)
        admin_pw = _rbw_get(admin_item)
        if admin_pw is None:
            return "fail", f"could not read admin credential from {admin_ref} (rbw missing or item absent)"

        client = OmadaClient(base)
        try:
            client.login(admin_user, admin_pw)
            del admin_pw
            uid = client.find_user_id(target)
            client.set_user_password(uid, new_value)
        except OmadaError as e:
            return "fail", str(e)
        return "ok", label
