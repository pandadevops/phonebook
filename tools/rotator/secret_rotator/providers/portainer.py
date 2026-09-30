"""Portainer EE API token provider (saas-portainer).

Lifecycle:
- POST /api/auth {username, password} → {jwt}
- GET /api/users/me → uid
- POST /api/users/{uid}/tokens {description, password} → {rawAPIKey, id}
- DELETE /api/users/{uid}/tokens/{old_id}

Schema fields:
  admin_key_ref         vw://item — vault entry holding admin password (password field)
  key_name              human-readable description (used as Portainer token label prefix)
  portainer_base_url    e.g. https://192.168.0.242:9000
  portainer_username    admin username (default reads from vault entry's username field if absent)
  portainer_tls_verify  bool, default False (homelab self-signed)
"""
from __future__ import annotations

import json
import os
import ssl
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone

from secret_rotator.schema import Provider

DEFAULT_UA = "secret-rotator/0.1 (+portainer)"


def _rbw_password(item: str) -> str:
    out = subprocess.run(["rbw", "get", item], capture_output=True, text=True, check=False)
    if out.returncode != 0:
        raise RuntimeError(f"rbw get '{item}' failed: {out.stderr.strip()}")
    v = out.stdout.strip()
    if not v:
        raise RuntimeError(f"rbw get '{item}' returned empty")
    return v


def _rbw_username(item: str) -> str | None:
    out = subprocess.run(
        ["rbw", "get", "--field", "username", item],
        capture_output=True, text=True, check=False,
    )
    if out.returncode != 0:
        return None
    v = out.stdout.strip()
    return v or None


def _resolve_admin_pwd(provider: Provider) -> str:
    ref = provider.admin_key_ref or ""
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"Portainer admin env var '{var}' not set")
        return v
    if ref.startswith("vw://"):
        return _rbw_password(ref[len("vw://"):])
    raise RuntimeError(
        "saas-portainer requires admin_key_ref=vw://item or env://VAR; "
        "got: " + repr(ref)
    )


def _resolve_admin_username(provider: Provider) -> str:
    explicit = getattr(provider, "portainer_username", None)
    if explicit:
        return explicit
    ref = provider.admin_key_ref or ""
    if ref.startswith("vw://"):
        u = _rbw_username(ref[len("vw://"):])
        if u:
            return u
    raise RuntimeError(
        "saas-portainer admin username unresolved. Set provider.portainer_username "
        "or store username on the vw:// item."
    )


def _ssl_ctx(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http(method: str, base: str, path: str, headers: dict[str, str],
          body: dict | None = None, tls_verify: bool = False) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    merged = {"User-Agent": DEFAULT_UA, "Accept": "application/json", **headers}
    if data is not None:
        merged.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(
        f"{base.rstrip('/')}{path}", data=data, headers=merged, method=method,
    )
    ctx = _ssl_ctx(tls_verify)
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
            payload = r.read().decode()
    except urllib.error.HTTPError as e:
        body_text = e.read().decode(errors="replace")
        raise RuntimeError(
            f"Portainer API {method} {path} → {e.code}: {body_text[:300]}"
        ) from None
    if not payload:
        return {}
    try:
        loaded = json.loads(payload)
        return loaded if isinstance(loaded, dict) else {"_list": loaded}
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"Portainer API {method} {path} returned non-JSON: {payload[:200]}"
        ) from e


class PortainerProvider:
    """Manage Portainer EE personal access tokens via admin auth.

    create_new_value() → (rawAPIKey, str(token_id))
    revoke_old(old_token_id) → DELETE the token
    """

    def _login(self, provider: Provider) -> tuple[str, str, bool, int]:
        """Returns (jwt, base_url, tls_verify, uid)."""
        base = getattr(provider, "portainer_base_url", None)
        if not base:
            raise RuntimeError(
                "saas-portainer requires portainer_base_url on provider "
                "(e.g. https://192.168.0.242:9000)"
            )
        tls_verify = bool(getattr(provider, "portainer_tls_verify", False))
        user = _resolve_admin_username(provider)
        pwd = _resolve_admin_pwd(provider)
        auth = _http(
            "POST", base, "/api/auth", {},
            {"username": user, "password": pwd},
            tls_verify=tls_verify,
        )
        jwt = auth.get("jwt")
        if not jwt:
            raise RuntimeError(f"Portainer /api/auth returned no jwt: keys={list(auth.keys())}")
        me = _http(
            "GET", base, "/api/users/me", {"Authorization": f"Bearer {jwt}"},
            tls_verify=tls_verify,
        )
        uid = me.get("Id")
        if uid is None:
            raise RuntimeError(f"Portainer /api/users/me returned no Id: keys={list(me.keys())}")
        return jwt, base, tls_verify, int(uid)

    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        jwt, base, tls_verify, uid = self._login(provider)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        # Portainer token creation requires admin pwd in body for re-confirm
        pwd = _resolve_admin_pwd(provider)
        description = f"rotator-{provider.key_name or 'portainer'}-{ts}"
        resp = _http(
            "POST", base, f"/api/users/{uid}/tokens",
            {"Authorization": f"Bearer {jwt}"},
            {"description": description, "password": pwd},
            tls_verify=tls_verify,
        )
        raw = resp.get("rawAPIKey") or resp.get("apiKey") or resp.get("token")
        if isinstance(raw, dict):
            raw = raw.get("rawAPIKey") or raw.get("key")
        # token id may be in apiKey.id or top-level id
        kid = None
        if isinstance(resp.get("apiKey"), dict):
            kid = resp["apiKey"].get("id")
        if kid is None:
            kid = resp.get("id")
        if not raw or kid is None:
            raise RuntimeError(
                f"Portainer create token response missing rawAPIKey/id: keys={list(resp.keys())}"
            )
        return str(raw), str(kid)

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        if not old_key_id:
            return None
        jwt, base, tls_verify, uid = self._login(provider)
        try:
            _http(
                "DELETE", base, f"/api/users/{uid}/tokens/{old_key_id}",
                {"Authorization": f"Bearer {jwt}"},
                tls_verify=tls_verify,
            )
        except RuntimeError as e:
            if "404" in str(e):
                return None
            raise
        return None
