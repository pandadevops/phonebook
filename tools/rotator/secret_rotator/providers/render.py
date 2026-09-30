"""Render PAT provider (saas-render-admin).

Distinct from the existing `saas-render` ManualProvider stub (consumer-only —
used when Render is the SECRET-CONSUMING surface, not the secret source).
This provider uses Render's Owner API Keys endpoint to programmatically
create + revoke owner-scoped PATs.

API (Render REST API v1):
- POST /v1/owners/{ownerId}/api-keys
    body: {"name": "<label>"}
    headers: {"Authorization": "Bearer <admin_pat>"}
    response: {"id": "apikey-...", "key": "rnd_...", ...}
- DELETE /v1/owners/{ownerId}/api-keys/{keyId}

Render does not provide a public "self" endpoint for PAT identity probe;
identity_probe uses GET /v1/owners/{ownerId}/api-keys list and matches by
partial. Best-effort.

Schema fields:
  admin_key_ref         vw://item | env://VAR — admin Render PAT
  key_name              human-readable label
  render_owner_id       owner uuid (from dashboard URL or GET /v1/owners)
"""
from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone

from secret_rotator.schema import Provider

RENDER_API_BASE = "https://api.render.com"
DEFAULT_UA = "secret-rotator/0.1 (+render)"


def _resolve_admin_key(provider: Provider) -> str:
    ref = provider.admin_key_ref or ""
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"Render admin key env var '{var}' not set")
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
    fallback = os.environ.get("RENDER_ADMIN_KEY")
    if not fallback:
        raise RuntimeError(
            "Render admin key unresolved. Set provider.admin_key_ref to "
            "vw://item or env://VAR, or export RENDER_ADMIN_KEY."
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
        raise RuntimeError(f"Render API {method} {url} → {e.code}: {body_text[:300]}") from None
    if not payload:
        return {}
    try:
        return json.loads(payload)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Render API {method} {url} returned non-JSON: {payload[:200]}") from e


class RenderAdminProvider:
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        admin = _resolve_admin_key(provider)
        owner = getattr(provider, "render_owner_id", None)
        if not owner:
            raise RuntimeError("saas-render-admin requires render_owner_id on provider")
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = f"rotator-{provider.key_name or 'render'}-{ts}"
        resp = _http(
            "POST",
            f"{RENDER_API_BASE}/v1/owners/{owner}/api-keys",
            {"Authorization": f"Bearer {admin}"},
            {"name": name},
        )
        if not isinstance(resp, dict):
            raise RuntimeError(f"Render create api_key returned non-object: {type(resp).__name__}")
        kid = resp.get("id")
        kval = resp.get("key") or resp.get("token")
        if not kid or not kval:
            raise RuntimeError(
                f"Render create api_key response missing id/key: keys={list(resp.keys())}"
            )
        return kval, str(kid)

    def identity_probe(self, provider: Provider, value: str) -> str | None:
        """Best-effort: list api-keys + match by partial."""
        if not value:
            return None
        owner = getattr(provider, "render_owner_id", None)
        if not owner:
            return None
        try:
            admin = _resolve_admin_key(provider)
        except RuntimeError:
            return None
        try:
            resp = _http(
                "GET",
                f"{RENDER_API_BASE}/v1/owners/{owner}/api-keys?limit=50",
                {"Authorization": f"Bearer {admin}"},
            )
        except RuntimeError:
            return None
        rows = resp if isinstance(resp, list) else (resp.get("data") or [])
        prefix = value[:8]
        for r in rows:
            item = r.get("apiKey") or r  # Render sometimes wraps in {apiKey: {...}}
            partial = item.get("partial_key") or item.get("partialKey") or ""
            if partial and prefix and partial.startswith(prefix[:6]):
                return str(item.get("id")) if item.get("id") else None
        return None

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        if not old_key_id:
            return None
        admin = _resolve_admin_key(provider)
        owner = getattr(provider, "render_owner_id", None)
        if not owner:
            return None
        try:
            _http(
                "DELETE",
                f"{RENDER_API_BASE}/v1/owners/{owner}/api-keys/{old_key_id}",
                {"Authorization": f"Bearer {admin}"},
            )
        except RuntimeError as e:
            if "404" in str(e):
                return None
            raise
        return None
