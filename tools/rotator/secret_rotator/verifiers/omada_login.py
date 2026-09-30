"""omada_login verifier — confirm a rotated Omada password works (PAN-901).

Logs in to the controller as the target user with the NEW value. errorCode 0 =
the password change took. This is the post-distribute confirmation that closes the
vault-before-push loop: if omada_password pushed successfully, the new value must
authenticate; if it didn't (Owner-gated PATCH, complexity reject), login fails and
the engine halts at the verify step with the account still on its old password.

Reads target_user + base_url from the Verify block. The new value is supplied by
the engine; never logged.
"""
from __future__ import annotations

from typing import Tuple

from secret_rotator.omada_api import verify_login
from secret_rotator.schema import Verify


class OmadaLoginVerifier:
    def check(self, verify: Verify, new_value: str) -> Tuple[str, str | None]:
        base = verify.omada_base_url
        user = verify.omada_target_user
        if not (base and user):
            return "fail", "omada_login verify requires omada_base_url + omada_target_user"
        ok, err = verify_login(base, user, new_value)
        if ok:
            return "ok", None
        return "fail", f"login with rotated password failed for {user}: {err}"
