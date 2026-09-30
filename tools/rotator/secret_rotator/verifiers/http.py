"""HTTP 200 verifier — GET URL, expect status code."""
from __future__ import annotations

import httpx

from secret_rotator.schema import Verify


class Http200Verifier:
    def check(self, verify: Verify, new_value: str | None = None) -> tuple[str, str | None]:
        if not verify.url:
            return "fail", "verify.url required for http_200"
        try:
            r = httpx.get(verify.url, timeout=verify.timeout_sec)
        except httpx.HTTPError as e:
            return "fail", f"request error: {e}"
        if r.status_code != verify.expect_status:
            return "fail", f"got {r.status_code}, expected {verify.expect_status}"
        return "ok", None
