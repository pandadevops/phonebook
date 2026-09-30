"""Cloudflare token verifier — GET /user/tokens/verify with the new bearer.

Uses the *new* token (not the admin key) to confirm the issued token is
active server-side.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from secret_rotator.schema import Verify

CF_USER_VERIFY_URL = "https://api.cloudflare.com/client/v4/user/tokens/verify"
DEFAULT_UA = "secret-rotator/0.1 (+https://gitlab.pandaops.dev/pandadevops/infra-manager)"


class CloudflareTokenVerifier:
    def check(
        self,
        verify: Verify | None,
        new_value: str | None = None,
    ) -> tuple[str, str | None]:
        if not new_value:
            return "fail", "cf-token-verify requires new_value"
        if verify and verify.url:
            url = verify.url
        elif new_value.startswith("cfat_"):
            if not verify or not verify.cf_account_id:
                return "fail", "account token verification requires cf_account_id"
            url = f"https://api.cloudflare.com/client/v4/accounts/{verify.cf_account_id}/tokens/verify"
        else:
            url = CF_USER_VERIFY_URL
        timeout = verify.timeout_sec if verify else 10
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {new_value}", "User-Agent": DEFAULT_UA},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                payload = r.read().decode()
        except urllib.error.HTTPError as e:
            return "fail", f"http {e.code}"
        except Exception as e:
            return "fail", f"request error: {e}"
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            return "fail", "non-json response"
        if not data.get("success"):
            return "fail", f"cf success=false: {data.get('errors')}"
        result = data.get("result") or {}
        if result.get("status") != "active":
            return "fail", f"token status={result.get('status')!r}"
        return "ok", None
