"""Render service env-var consumer.

Render's API requires sending the *full* env-var list on update. Flow:
  1. GET  /v1/services/:serviceId/env-vars       — fetch current list
  2. swap target key in-memory
  3. PUT  /v1/services/:serviceId/env-vars       — full list back

Token resolution:
1. $RENDER_API_KEY env (preferred for non-interactive use)
2. raise — Render token currently lives in Tier-1 manual rotation. No
   Keychain/VW lookup in Phase 4; add in Phase 4.5 once VW lookup helper
   landed.

Render API:
  base   = https://api.render.com
  list   = GET   /v1/services/:serviceId/env-vars
  update = PUT   /v1/services/:serviceId/env-vars

Update body shape (per Render docs):
  [{"key": "FOO", "value": "bar"}, ...]

Render auto-redeploys the service on env change.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from secret_rotator.schema import Consumer

DEFAULT_BASE_URL = "https://api.render.com"
DEFAULT_UA = "secret-rotator/0.1 (+https://gitlab.pandaops.dev/pandadevops/infra-manager)"


def _resolve_token() -> str:
    env = os.environ.get("RENDER_API_KEY")
    if env:
        return env
    raise RuntimeError(
        "Render API key unresolved. Set $RENDER_API_KEY in env. "
        "Phase 4.5 will add vw://render-api-key lookup."
    )


def _http_json(method: str, url: str, headers: dict[str, str], body=None):
    data = json.dumps(body).encode() if body is not None else None
    merged = {"User-Agent": DEFAULT_UA, **headers}
    req = urllib.request.Request(url, data=data, headers=merged, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            payload = r.read().decode()
    except urllib.error.HTTPError as e:
        body_text = e.read().decode(errors="replace")
        raise RuntimeError(f"Render API {method} {url} → {e.code}: {body_text[:300]}") from None
    if not payload:
        return None
    try:
        return json.loads(payload)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Render API {method} {url} returned non-JSON: {payload[:200]}") from e


class RenderEnvConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> tuple[str, str]:
        # Reuse Consumer.service_id and a render-specific env_key field. We
        # accept either env_var (legacy) or env_key as the variable name.
        service_id = consumer.service_id
        env_key = consumer.env_var
        if not service_id or not env_key:
            raise ValueError(
                "render-env consumer requires service_id + env_var (the var key)"
            )

        base_url = os.environ.get("RENDER_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
        target_label = f"render:{service_id}/{env_key}"

        if dry_run:
            return "skipped", target_label

        token = _resolve_token()
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

        # 1. GET current env-var list. Render returns:
        #    [{"envVar": {"key": "...", "value": "..."}}, ...]
        list_resp = _http_json(
            "GET",
            f"{base_url}/v1/services/{service_id}/env-vars",
            headers,
        )
        if not isinstance(list_resp, list):
            raise RuntimeError(
                f"Render env-vars GET returned unexpected shape: {type(list_resp).__name__}"
            )

        # 2. Build full list with target key swapped (or appended).
        new_list: list[dict] = []
        found = False
        for item in list_resp:
            ev = item.get("envVar") if isinstance(item, dict) else None
            if not isinstance(ev, dict):
                continue
            k = ev.get("key")
            if k == env_key:
                new_list.append({"key": k, "value": new_value})
                found = True
            else:
                new_list.append({"key": k, "value": ev.get("value", "")})
        if not found:
            new_list.append({"key": env_key, "value": new_value})

        # 3. PUT full list.
        put_headers = dict(headers)
        put_headers["Content-Type"] = "application/json"
        _http_json(
            "PUT",
            f"{base_url}/v1/services/{service_id}/env-vars",
            put_headers,
            new_list,
        )
        return "ok", target_label
