"""Cloudflare Tunnel connector-token provider (saas-cf-tunnel).

Distinct from CloudflareProvider (which rotates CF API tokens via /user/tokens).
Tunnel connector tokens are obtained via:

  GET /accounts/:account_id/cfd_tunnel/:tunnel_id/token
    Authorization: Bearer <admin_key>

The endpoint returns the CURRENT token. To force rotation, call:

  POST /accounts/:account_id/cfd_tunnel/:tunnel_id/rotate_credentials

…which re-issues the connector secret. The new token retrievable via the
GET above is then the rotated value.

Schema fields:
  admin_key_ref         vw://item | env://VAR — CF admin token w/ Tunnel:Edit
  cf_account_id         account uuid
  cf_tunnel_id          tunnel uuid (lives on Provider.policy_template? no — new field)

The connector token has only one "id" — the tunnel itself. We use the tunnel
id as key_id so state file is meaningful but value-less.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import subprocess
import urllib.error
import urllib.request

from secret_rotator.schema import Provider

CF_API_BASE = "https://api.cloudflare.com/client/v4"
DEFAULT_UA = "secret-rotator/0.1 (+cf-tunnel)"


def _resolve_admin_key(provider: Provider) -> str:
    ref = provider.admin_key_ref or ""
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"CF admin key env var '{var}' not set")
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
    fallback = os.environ.get("CLOUDFLARE_ADMIN_KEY")
    if not fallback:
        raise RuntimeError(
            "CF admin key unresolved. Set provider.admin_key_ref to vw://item or env://VAR."
        )
    return fallback


def _http(method: str, url: str, headers: dict[str, str], body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    merged = {"User-Agent": DEFAULT_UA, **headers}
    if data is not None:
        merged.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=merged, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            payload = r.read().decode()
    except urllib.error.HTTPError as e:
        body_text = e.read().decode(errors="replace")
        raise RuntimeError(f"CF API {method} {url} → {e.code}: {body_text[:300]}") from None
    try:
        return json.loads(payload)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"CF API {method} {url} returned non-JSON: {payload[:200]}") from e


class CfTunnelTokenProvider:
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        admin = _resolve_admin_key(provider)
        account_id = provider.cf_account_id
        tunnel_id = getattr(provider, "cf_tunnel_id", None)
        if not account_id or not tunnel_id:
            raise RuntimeError(
                "saas-cf-tunnel requires cf_account_id + cf_tunnel_id on provider"
            )
        hdr = {"Authorization": f"Bearer {admin}"}
        # Step 1: rotate the tunnel secret server-side. The mechanism depends on
        # how the tunnel is managed:
        #   - locally-managed (credentials-file)  -> POST .../rotate_credentials
        #   - remotely-managed (token/dashboard)  -> PATCH .../cfd_tunnel/{id}
        #       with a freshly-minted tunnel_secret. rotate_credentials 404s on
        #       these (confirmed 2026-06-24, pandaops-observability post Pi4->Pi5
        #       token-mode cutover). Detect via the tunnel's `remote_config` flag.
        info = _http(
            "GET", f"{CF_API_BASE}/accounts/{account_id}/cfd_tunnel/{tunnel_id}", hdr
        )
        remote_managed = bool((info.get("result") or {}).get("remote_config"))
        if remote_managed:
            # CF requires a tunnel_secret of >=32 bytes, base64-encoded. The
            # rotator mints it (no external openssl/scp). PATCH atomically
            # invalidates the prior connector token.
            new_secret = base64.b64encode(secrets.token_bytes(32)).decode()
            patch_url = f"{CF_API_BASE}/accounts/{account_id}/cfd_tunnel/{tunnel_id}"
            res = _http("PATCH", patch_url, hdr, {"tunnel_secret": new_secret})
            if not res.get("success"):
                raise RuntimeError(
                    f"CF tunnel PATCH tunnel_secret failed for tunnel={tunnel_id} "
                    f"account={account_id}: {res.get('errors')}. Verify admin_key_ref "
                    f"({provider.admin_key_ref}) has account-wide Tunnel:Edit scope."
                )
        else:
            rotate_url = f"{CF_API_BASE}/accounts/{account_id}/cfd_tunnel/{tunnel_id}/rotate_credentials"
            rot = _http("POST", rotate_url, hdr)
            if not rot.get("success"):
                raise RuntimeError(
                    f"CF tunnel rotate_credentials failed for tunnel={tunnel_id} account={account_id}: "
                    f"{rot.get('errors')}. Verify admin_key_ref ({provider.admin_key_ref}) has "
                    f"account-wide Tunnel:Edit scope (per-tunnel scope rejects sibling tunnels)."
                )
        # Step 2: fetch the new connector token.
        tok_url = f"{CF_API_BASE}/accounts/{account_id}/cfd_tunnel/{tunnel_id}/token"
        tok = _http("GET", tok_url, {"Authorization": f"Bearer {admin}"})
        if not tok.get("success"):
            raise RuntimeError(
                f"CF tunnel token fetch failed for tunnel={tunnel_id} account={account_id}: "
                f"{tok.get('errors')}. Verify admin_key_ref ({provider.admin_key_ref}) has "
                f"account-wide Tunnel:Read+Edit scope."
            )
        # API returns the token as a bare string in `result`.
        # Finding #5 (2026-06-15 rotator session): success=true + result=null surfaces
        # when admin_key_ref token is scoped to ONE tunnel and is asked about a
        # sibling tunnel in the same account. The CF API does not error — it
        # silently nulls the result. Distinguish that case here.
        new_value = tok.get("result")
        if new_value is None:
            raise RuntimeError(
                f"CF tunnel token returned null for tunnel={tunnel_id} account={account_id} "
                f"despite success=true. Likely cause: admin_key_ref ({provider.admin_key_ref}) "
                f"is scoped to a different tunnel and silently no-ops on this one. "
                f"Re-mint that CF API token with account-wide Tunnel:Read+Edit (Account-scoped)."
            )
        if not isinstance(new_value, str) or not new_value:
            raise RuntimeError(
                f"CF tunnel token response invalid for tunnel={tunnel_id}: "
                f"result type={type(new_value).__name__} value={new_value!r}"
            )
        return new_value, tunnel_id

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        # rotate_credentials atomically invalidates the prior connector secret.
        return None
