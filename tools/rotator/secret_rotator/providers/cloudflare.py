"""Cloudflare API token provider.

Issues new CF API tokens via the User Tokens API and revokes old tokens by
ID. Uses an *admin* CF API token (the rotation key) — separate from the
tokens being rotated. Admin key MUST have `User:User Tokens:Edit` scope.

Admin key resolution (in order):
1. provider.admin_key_ref = "env://VAR"  → os.environ[VAR]
2. provider.admin_key_ref = "vw://item"  → rbw get <item> (Mac only)
3. fallback: $CLOUDFLARE_ADMIN_KEY env

Token issuance flow (CF API v4):
- User token mode: POST /user/tokens and DELETE /user/tokens/:id
- Account token mode (cf_account_id): POST /accounts/:id/tokens and
  DELETE /accounts/:id/tokens/:token_id
  Response: {result: {id, value, status, ...}}

The new token *value* is returned only ONCE on creation; rotator must hand
it directly to consumers/state. Never logged, never re-fetched.

Phase 4 keeps the policy template lean: read from `provider.policy_template`
(JSON file path, repo-relative). If unset, fall back to a hardcoded
zone:read template — useful for the canary E2E proof.
"""
from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from secret_rotator.schema import Provider

CF_API_BASE = "https://api.cloudflare.com/client/v4"
DEFAULT_UA = "secret-rotator/0.1 (+https://gitlab.pandaops.dev/pandadevops/infra-manager)"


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
        out = subprocess.run(
            ["rbw", "get", item],
            capture_output=True,
            text=True,
            check=False,
        )
        if out.returncode != 0:
            raise RuntimeError(f"rbw get '{item}' failed: {out.stderr.strip()}")
        v = out.stdout.strip()
        if not v:
            raise RuntimeError(f"rbw get '{item}' returned empty")
        return v
    fallback = os.environ.get("CLOUDFLARE_ADMIN_KEY")
    if not fallback:
        raise RuntimeError(
            "CF admin key unresolved. Set provider.admin_key_ref to "
            "env://VAR or vw://item, or export CLOUDFLARE_ADMIN_KEY."
        )
    return fallback


def _default_policy() -> list[dict]:
    """Zone:Read on all zones — safe canary template for Phase 4 E2E."""
    return [
        {
            "effect": "allow",
            "resources": {"com.cloudflare.api.account.zone.*": "*"},
            "permission_groups": [
                {"id": "c8fed203ed3043cba015a93ad1616f1f", "name": "Zone Read"}
            ],
        }
    ]


def _load_policy(provider: Provider, repo_root: Path | None) -> list[dict]:
    if not provider.policy_template:
        return _default_policy()
    root = repo_root or Path.cwd()
    path = (root / provider.policy_template).resolve()
    if not path.exists():
        raise FileNotFoundError(f"CF policy template not found: {path}")
    data = json.loads(path.read_text())
    if not isinstance(data, list):
        raise ValueError(f"CF policy template must be a JSON array, got {type(data).__name__}")
    return data


def _http_json(method: str, url: str, headers: dict[str, str], body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    merged = {"User-Agent": DEFAULT_UA, **headers}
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


class CloudflareProvider:
    def _token_path(self, provider: Provider) -> str:
        if provider.cf_account_id:
            return f"/accounts/{provider.cf_account_id}/tokens"
        return "/user/tokens"

    def _token_url(self, provider: Provider, token_id: str | None = None) -> str:
        path = self._token_path(provider)
        if token_id:
            path += f"/{token_id}"
        return f"{CF_API_BASE}{path}"

    def _user_token_url(self, token_id: str | None = None) -> str:
        path = "/user/tokens"
        if token_id:
            path += f"/{token_id}"
        return f"{CF_API_BASE}{path}"

    @staticmethod
    def _is_account_auth_rejection(exc: RuntimeError, token: str) -> bool:
        """True when an account-tokens endpoint rejected a non-cfat_ user token."""
        if token.startswith("cfat_"):
            return False
        msg = str(exc)
        return "→ 401:" in msg or "→ 403:" in msg

    def identity_probe(self, provider: Provider, current_value: str) -> str | None:
        """Return the upstream token ID for the currently stored token."""
        urls: list[str] = []
        if provider.cf_account_id:
            urls.append(f"{CF_API_BASE}/accounts/{provider.cf_account_id}/tokens/verify")
        if not current_value.startswith("cfat_"):
            urls.append(f"{CF_API_BASE}/user/tokens/verify")
        for idx, url in enumerate(urls):
            try:
                resp = _http_json(
                    "GET",
                    url,
                    {"Authorization": f"Bearer {current_value}"},
                )
            except RuntimeError as exc:
                if idx + 1 < len(urls) and self._is_account_auth_rejection(exc, current_value):
                    continue
                if not provider.cf_account_id:
                    return None
                raise
            result = resp.get("result") or {}
            if resp.get("success") and result.get("id"):
                return result.get("id")
        return None

    def create_new_value(
        self,
        provider: Provider,
        repo_root: Path | None = None,
    ) -> tuple[str, str]:
        admin_key = _resolve_admin_key(provider)
        policies = _load_policy(provider, repo_root)
        # Token name embeds rotator+timestamp for human audit; non-secret.
        name = f"rotator-{provider.key_name or 'token'}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        body = {"name": name, "policies": policies}
        if provider.min_validity_sec:
            expires_on = datetime.now(timezone.utc) + timedelta(seconds=provider.min_validity_sec)
            body["expires_on"] = expires_on.isoformat().replace("+00:00", "Z")
        headers = {"Authorization": f"Bearer {admin_key}", "Content-Type": "application/json"}
        try:
            resp = _http_json("POST", self._token_url(provider), headers, body)
        except RuntimeError as exc:
            if provider.cf_account_id and self._is_account_auth_rejection(exc, admin_key):
                resp = _http_json("POST", self._user_token_url(), headers, body)
            else:
                raise
        if not resp.get("success"):
            errs = resp.get("errors") or []
            raise RuntimeError(f"CF create token failed: {errs}")
        result = resp.get("result") or {}
        new_value = result.get("value")
        new_id = result.get("id")
        if not new_value or not new_id:
            raise RuntimeError("CF create token response missing value/id")
        return new_value, new_id

    def revoke_old(
        self,
        provider: Provider,
        old_key_id: str | None,
    ) -> None:
        if not old_key_id:
            return None
        admin_key = _resolve_admin_key(provider)
        headers = {"Authorization": f"Bearer {admin_key}"}
        try:
            _http_json("DELETE", self._token_url(provider, old_key_id), headers)
        except RuntimeError as exc:
            if "404" in str(exc):
                return None
            if provider.cf_account_id and self._is_account_auth_rejection(exc, admin_key):
                try:
                    _http_json("DELETE", self._user_token_url(old_key_id), headers)
                    return None
                except RuntimeError as fallback_exc:
                    if "404" in str(fallback_exc):
                        return None
                    raise
            raise
        return None

    def rollback_new(
        self,
        provider: Provider,
        new_key_id: str | None,
    ) -> None:
        return self.revoke_old(provider, new_key_id)
