"""Render env-var presence verifier.

GET /v1/services/:serviceId/env-vars and confirm key present + non-empty.

verify.url shape: "<service_id>/<env_key>".
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from secret_rotator.schema import Verify

DEFAULT_BASE_URL = "https://api.render.com"
DEFAULT_UA = "secret-rotator/0.1 (+https://gitlab.pandaops.dev/pandadevops/infra-manager)"


def _resolve_token() -> str:
    env = os.environ.get("RENDER_API_KEY")
    if env:
        return env
    raise RuntimeError("Render API key unresolved (set $RENDER_API_KEY).")


class RenderEnvPresentVerifier:
    def check(
        self,
        verify: Verify | None,
        new_value: str | None = None,
    ) -> tuple[str, str | None]:
        if not verify or not verify.url or "/" not in verify.url:
            return "fail", "verify.url must be 'service_id/env_key'"
        service_id, env_key = verify.url.split("/", 1)
        base = os.environ.get("RENDER_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
        api_url = f"{base}/v1/services/{service_id}/env-vars"
        try:
            token = _resolve_token()
        except RuntimeError as e:
            return "fail", str(e)
        req = urllib.request.Request(
            api_url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
                "User-Agent": DEFAULT_UA,
            },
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
        if not isinstance(data, list):
            return "fail", f"unexpected shape {type(data).__name__}"
        for item in data:
            ev = item.get("envVar") if isinstance(item, dict) else None
            if isinstance(ev, dict) and ev.get("key") == env_key:
                if ev.get("value"):
                    return "ok", None
                return "fail", f"{env_key} present but value empty"
        return "fail", f"{env_key} not found in env-vars"
