"""gitlab-pat-verify verifier — confirms a freshly-issued PAT works.

GET <base>/api/v4/personal_access_tokens/self with PRIVATE-TOKEN header.
Expects 200 + JSON with .active == true. Optional .expected_user check.

Manifest block:

    verify:
      kind: gitlab-pat-verify
      url: https://gitlab.example.com      # base — /api/v4/... appended
      timeout_sec: 5
      expected_user: alice                 # optional identity binding
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from secret_rotator._config import default_gitlab_base_url
from secret_rotator.schema import Verify


class GitlabPatVerifier:
    def check(self, verify: Verify, new_value: str | None = None) -> tuple[str, str | None]:
        if new_value is None:
            return "fail", "gitlab-pat-verify requires new_value"
        base = (verify.url or default_gitlab_base_url()).rstrip("/")
        url = f"{base}/api/v4/personal_access_tokens/self"
        req = urllib.request.Request(
            url,
            headers={
                "PRIVATE-TOKEN": new_value,
                "User-Agent": "secret-rotator/gitlab-pat-verify",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=verify.timeout_sec) as r:
                status = r.status
                raw = r.read()
        except urllib.error.HTTPError as e:
            return "fail", f"http {e.code}, expected 200"
        except (urllib.error.URLError, OSError) as e:
            return "fail", f"request error: {e}"
        if status != 200:
            return "fail", f"http {status}, expected 200"
        try:
            data = json.loads(raw)
        except ValueError as e:
            return "fail", f"invalid json: {e}"
        if not data.get("active"):
            return "fail", f"PAT not active: revoked={data.get('revoked')} expires_at={data.get('expires_at')}"
        # Identity binding (optional) — Verify schema has expected_user (PAN-477).
        expected_user = getattr(verify, "expected_user", None)
        if expected_user:
            uid = data.get("user_id")
            uname = (data.get("user") or {}).get("username")
            target = str(expected_user)
            candidates = [str(x) for x in (uid, uname) if x is not None]
            if target not in candidates:
                return "fail", (
                    f"user mismatch: PAT belongs to {candidates!r}, expected {expected_user!r}. "
                    f"PAN-477 guardrail."
                )
        return "ok", None


class GitlabRunnerVerifier:
    """Verify a runner auth token (glrt-*) via POST /api/v4/runners/verify."""

    def check(self, verify: Verify, new_value: str | None = None) -> tuple[str, str | None]:
        if new_value is None:
            return "fail", "gitlab-runner-verify requires new_value"
        base = (verify.url or default_gitlab_base_url()).rstrip("/")
        url = f"{base}/api/v4/runners/verify"
        body = json.dumps({"token": new_value}).encode()
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "secret-rotator/gitlab-runner-verify",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=verify.timeout_sec) as r:
                status = r.status
        except urllib.error.HTTPError as e:
            return "fail", f"http {e.code}, expected 200"
        except (urllib.error.URLError, OSError) as e:
            return "fail", f"request error: {e}"
        if status != 200:
            return "fail", f"http {status}, expected 200"
        return "ok", None
