"""GitLab CI variable presence verifier.

Historically assumed masked variable values cannot be read back from the
API — verify is by presence + masked flag. (On recent GitLab CE, the
instance DOES return real masked values over this API path; for value

URL convention: verify.url should be the project ID + var key combined,
e.g. "1/ROTATOR_E2E_CANARY". Falls back to verify.url being a full path.

Token resolution mirrors the consumer: $GITLAB_TOKEN env then Mac Keychain.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from secret_rotator._config import default_gitlab_base_url, default_gitlab_host, default_user_agent
from secret_rotator.schema import Verify

DEFAULT_BASE_URL = default_gitlab_base_url()
DEFAULT_UA = default_user_agent()


def _resolve_token(token_ref: str | None = None) -> str:
    if token_ref:
        item = token_ref[len("vw://"):] if token_ref.startswith("vw://") else token_ref
        out = subprocess.run(["rbw", "get", item], capture_output=True, text=True, check=False)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
        raise RuntimeError(
            f"GitLab verify token_ref '{token_ref}' unresolved via rbw (exit {out.returncode}): "
            f"{out.stderr.strip()[:120]}"
        )
    env = os.environ.get("GITLAB_TOKEN")
    if env:
        return env
    if shutil.which("security") is None:
        raise RuntimeError("GITLAB_TOKEN not set and macOS Keychain 'security' CLI unavailable.")
    out = subprocess.run(
        ["security", "find-internet-password", "-s", default_gitlab_host(), "-w"],
        capture_output=True,
        text=True,
        check=False,
    )
    if out.returncode == 0 and out.stdout.strip():
        return out.stdout.strip()
    raise RuntimeError("GitLab token unresolved (set verify.token_ref, $GITLAB_TOKEN, or fix Keychain ACL).")


class GitlabVarPresentVerifier:
    def check(
        self,
        verify: Verify | None,
        new_value: str | None = None,
    ) -> tuple[str, str | None]:
        if not verify or not verify.url:
            return "fail", "verify.url required (project_id/var_key)"
        # verify.url is "<project_id>/<var_key>"
        if "/" not in verify.url:
            return "fail", "verify.url must be 'project_id/var_key'"
        project_id, var_key = verify.url.split("/", 1)
        base = os.environ.get("GITLAB_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
        api_url = f"{base}/api/v4/projects/{project_id}/variables/{urllib.parse.quote(var_key, safe='')}"
        try:
            token = _resolve_token(verify.token_ref)
        except RuntimeError as e:
            return "fail", str(e)
        req = urllib.request.Request(
            api_url,
            headers={"PRIVATE-TOKEN": token, "User-Agent": DEFAULT_UA},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=verify.timeout_sec) as r:
                payload = r.read().decode()
        except urllib.error.HTTPError as e:
            return "fail", f"http {e.code}"
        except Exception as e:
            return "fail", f"request error: {e}"
        try:
            data = json.loads(payload)
        except json.JSONDecodeError:
            return "fail", "non-json response"
        if data.get("key") != var_key:
            return "fail", f"key mismatch: got {data.get('key')!r}"
        if not data.get("value"):
            return "fail", "value empty"
        return "ok", None
