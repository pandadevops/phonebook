"""Resend API-key provider (saas-resend).

Rotates a Resend API key by minting a fresh one and deleting the old, using a
full-access Resend key as the rotation admin credential. (Sending-access keys
cannot create other keys — the rotation credential MUST be full-access.)

API (Resend REST API):
- POST /api-keys
    body:   {"name": "<label>", "permission": "sending_access"[, "domain_id": "<id>"]}
    headers:{"Authorization": "Bearer <admin>"}
    response:{"id": "<key_id>", "token": "re_..."}
- DELETE /api-keys/{keyId}    (idempotent — 404 treated as already-gone)

Resend exposes no endpoint that returns an existing key's value or a partial,
so `identity_probe` cannot match a value to a key id — it returns None.

Schema fields:
  admin_key_ref     vw://item | env://VAR — full-access Resend key (rotator admin)
  key_name          human-readable label stem for the minted key
  resend_domain_id  optional — scope the key to a verified sending domain
"""
from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone

from secret_rotator.schema import Provider

RESEND_API_BASE = "https://api.resend.com"
DEFAULT_UA = "secret-rotator/0.1 (+resend)"


def _resolve_admin_key(provider: Provider) -> str:
    ref = provider.admin_key_ref or ""
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"Resend admin key env var '{var}' not set")
        return v
    if ref.startswith("vw://"):
        item = ref[len("vw://"):]
        out = subprocess.run(["rbw", "get", item], capture_output=True, text=True, check=False)
        if out.returncode != 0:
            raise RuntimeError(f"rbw get '{item}' failed: {out.stderr.strip()}")
        v = out.stdout.strip()
        if not v:
            raise RuntimeError(f"rbw get '{item}' returned empty")
        return v
    fallback = os.environ.get("RESEND_ADMIN_KEY")
    if not fallback:
        raise RuntimeError(
            "Resend admin key unresolved. Set provider.admin_key_ref to "
            "vw://item or env://VAR, or export RESEND_ADMIN_KEY."
        )
    return fallback


def _http(method: str, url: str, headers: dict[str, str], body: dict | None = None) -> dict | list:
    data = json.dumps(body).encode() if body is not None else None
    merged = {"User-Agent": DEFAULT_UA, "Accept": "application/json", **headers}
    if data is not None:
        merged.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=merged, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            payload = r.read().decode()
    except urllib.error.HTTPError as e:
        body_text = e.read().decode(errors="replace")
        raise RuntimeError(f"Resend API {method} {url} → {e.code}: {body_text[:300]}") from None
    if not payload:
        return {}
    try:
        return json.loads(payload)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Resend API {method} {url} returned non-JSON: {payload[:200]}") from e


class ResendProvider:
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        admin = _resolve_admin_key(provider)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        name = f"{provider.key_name or 'resend'}-{ts}"
        body: dict[str, str] = {"name": name, "permission": "sending_access"}
        domain_id = getattr(provider, "resend_domain_id", None)
        if domain_id:
            body["domain_id"] = domain_id
        resp = _http(
            "POST",
            f"{RESEND_API_BASE}/api-keys",
            {"Authorization": f"Bearer {admin}"},
            body,
        )
        if not isinstance(resp, dict):
            raise RuntimeError(f"Resend create api_key returned non-object: {type(resp).__name__}")
        kid = resp.get("id")
        kval = resp.get("token") or resp.get("key")
        if not kid or not kval:
            raise RuntimeError(
                f"Resend create api_key response missing id/token: keys={list(resp.keys())}"
            )
        return kval, str(kid)

    def identity_probe(self, provider: Provider, value: str) -> str | None:
        """Resend exposes no value/partial on GET /api-keys, so a value cannot be
        mapped back to a key id. No reliable probe — always None."""
        return None

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        if not old_key_id:
            return None
        admin = _resolve_admin_key(provider)
        try:
            _http(
                "DELETE",
                f"{RESEND_API_BASE}/api-keys/{old_key_id}",
                {"Authorization": f"Bearer {admin}"},
            )
        except RuntimeError as e:
            if "404" in str(e):
                return None
            raise
        return None
