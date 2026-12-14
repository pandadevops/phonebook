"""Anthropic Admin API key provider (saas-anthropic-admin).

Distinct from the legacy `saas-anthropic` ManualProvider kind (UI-only).
This provider uses Anthropic's Admin API to programmatically create + revoke
organization API keys. Admin auth requires an admin-scoped key (different
key family — `sk-ant-admin-*`) issued at console.anthropic.com →
Settings → Admin keys.

API:
- POST /v1/organizations/api_keys
    body: {"name": "<label>"}
    headers: {"x-api-key": <admin_key>, "anthropic-version": "2023-06-01"}
    response: {"id": "apikey_...", "key": "sk-ant-api...", ...}
    The full key is returned ONLY ONCE at creation.
- POST /v1/organizations/api_keys/{id}
    body: {"status": "inactive"}  # soft-revoke
    Anthropic does not delete keys, only deactivates.

Schema fields:
  admin_key_ref         vw://item | env://VAR — admin-scoped Anthropic key
  key_name              human-readable label
"""
from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone

from secret_rotator.schema import Provider

ANTHROPIC_API_BASE = "https://api.anthropic.com"
DEFAULT_UA = "secret-rotator/0.1 (+anthropic-admin)"
DEFAULT_VERSION = "2023-06-01"


def _resolve_admin_key(provider: Provider) -> str:
    ref = provider.admin_key_ref or ""
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"Anthropic admin key env var '{var}' not set")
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
    fallback = os.environ.get("ANTHROPIC_ADMIN_KEY")
    if not fallback:
        raise RuntimeError(
            "Anthropic admin key unresolved. Set provider.admin_key_ref to "
            "vw://item or env://VAR, or export ANTHROPIC_ADMIN_KEY."
        )
    return fallback


def _http(method: str, url: str, headers: dict[str, str], body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    merged = {"User-Agent": DEFAULT_UA, "anthropic-version": DEFAULT_VERSION, **headers}
    if data is not None:
        merged.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=merged, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            payload = r.read().decode()
    except urllib.error.HTTPError as e:
        body_text = e.read().decode(errors="replace")
        raise RuntimeError(f"Anthropic API {method} {url} → {e.code}: {body_text[:300]}") from None
    if not payload:
        return {}
    try:
        return json.loads(payload)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Anthropic API {method} {url} returned non-JSON: {payload[:200]}") from e


class AnthropicAdminProvider:
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        admin = _resolve_admin_key(provider)
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = f"rotator-{provider.key_name or 'anthropic'}-{ts}"
        resp = _http(
            "POST",
            f"{ANTHROPIC_API_BASE}/v1/organizations/api_keys",
            {"x-api-key": admin},
            {"name": name},
        )
        kid = resp.get("id")
        # Anthropic returns the secret as `key` on creation.
        kval = resp.get("key") or resp.get("api_key")
        if not kid or not kval:
            raise RuntimeError(
                f"Anthropic create api_key response missing id/key: keys={list(resp.keys())}"
            )
        return kval, str(kid)

    def identity_probe(self, provider: Provider, value: str) -> str | None:
        """Return api_key id for an existing value, or None.

        There is no public 'self' endpoint for API keys, so probe via the
        admin list endpoint and match by key prefix. Falls back to None
        when admin key lacks list scope.
        """
        if not value:
            return None
        try:
            admin = _resolve_admin_key(provider)
        except RuntimeError:
            return None
        try:
            resp = _http(
                "GET",
                f"{ANTHROPIC_API_BASE}/v1/organizations/api_keys?limit=100",
                {"x-api-key": admin},
            )
        except RuntimeError:
            return None
        # Match by partial-hint (Anthropic returns key prefix in list responses,
        # never the full secret). Caller uses this only to find the id of the
        # CURRENT key, so prefix match against value's first chars is best-effort.
        prefix_hint = value[:12]
        for item in resp.get("data", []) or []:
            partial = item.get("partial_key_hint") or item.get("key") or ""
            if partial and prefix_hint and partial.startswith(prefix_hint[:8]):
                return str(item.get("id")) if item.get("id") else None
        return None

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        if not old_key_id:
            return None
        admin = _resolve_admin_key(provider)
        # Anthropic uses POST {status:inactive} for revocation, not DELETE.
        try:
            _http(
                "POST",
                f"{ANTHROPIC_API_BASE}/v1/organizations/api_keys/{old_key_id}",
                {"x-api-key": admin},
                {"status": "inactive"},
            )
        except RuntimeError as e:
            if "404" in str(e):
                return None
            raise
        return None


def _resolve_ref(ref: str, env_fallback_var: str | None) -> str:
    """Generic vw:// | env:// resolver. Same algorithm as _resolve_admin_key but accepts arbitrary ref string + fallback env var name."""
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"Env var '{var}' not set")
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
    if env_fallback_var:
        v = os.environ.get(env_fallback_var)
        if v:
            return v
    raise RuntimeError(f"Cannot resolve ref '{ref}' — must be vw:// or env://")


class AnthropicManagedProvider:
    """Hybrid provider for Anthropic API keys (PAN-498 #2 plan B).

    Anthropic's Admin API has no key-create endpoint — keys can only be
    minted via the console UI. This provider works around that by:

    1. Operator creates a new key in console.anthropic.com → Settings → API Keys
    2. Operator captures the new value into VW (item name in `admin_key_ref`)
    3. `create_new_value` reads the value from VW (no API call)
    4. After successful distribution + verify, `revoke_old` POSTs
       `{"status": "inactive"}` to the OLD key's id via the persistent
       admin token (separate VW item in `revoke_admin_ref`).

    Identity binding: post-capture, the provider lists all active org keys
    via the admin endpoint, picks the newest by `created_at`, treats that
    id as `new_key_id`. State carries forward — next rotation's old_key_id
    is this rotation's new_key_id.

    First-time migration from saas-anthropic ManualProvider: state may be
    fresh (no old_key_id). revoke_old is a no-op when old_key_id is None.
    First rotation under managed flow records the apikey- id; subsequent
    rotations are autonomous on the disable-old half.

    Vault-prestaged flow: because the operator pre-stages the NEW value into
    the vault BEFORE rotate (step 2 is a precondition of step 3), reading the
    current vault value during a rotation yields the NEW key, never the old
    one. `probe_vault_is_new_value` tells the engine's identity-probe
    fallback to skip vault consumers, and `resolve_old_key_id` provides the
    correct old id when state carry-forward is missing (2026-12-14 incident:
    the probe bound old_key_id to the new key's id and revoke_old disabled
    the live new key).
    """

    # Engine contract: see class docstring. When True, _step_create must not
    # run the read_current()/identity_probe() pre-flight — the vault already
    # holds the NEW value by the time rotate runs.
    probe_vault_is_new_value = True

    def resolve_old_key_id(self, provider: Provider, exclude_key_id: str | None) -> str | None:
        """Best-effort id of the still-active key that is NOT the new one.

        The true old key in the prestaged-vault flow is the newest ACTIVE org
        key other than the newly adopted one. Returns None when the admin
        token lacks list scope, the API fails, or no other active key exists
        (first rotation under this flow) — callers treat None as "no safe
        revoke target".
        """
        if not provider.revoke_admin_ref:
            return None
        try:
            admin = _resolve_ref(provider.revoke_admin_ref, "ANTHROPIC_ADMIN_KEY")
            resp = _http(
                "GET",
                f"{ANTHROPIC_API_BASE}/v1/organizations/api_keys?limit=100&status=active",
                {"x-api-key": admin},
            )
        except Exception:  # noqa: BLE001 — best-effort by contract; fail safe (None = no revoke target)
            # Includes RuntimeError (HTTP failures), FileNotFoundError/OSError
            # (rbw not installed — Linux CI), and vault-locked/timeout errors.
            # The engine's post-mint guard then clears the revoke target, which
            # leaves an old key active (recoverable) instead of risking a
            # blind revoke.
            return None
        candidates = [
            k
            for k in (resp.get("data") or [])
            if k.get("id")
            and str(k.get("id")) != (exclude_key_id or "")
            # Client-side backstop in case the server ignores the
            # status=active query param (revoking an already-inactive key
            # would be harmless, but picking a non-active key as the old
            # target misstates which credential was live).
            and (k.get("status") or "active") == "active"
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda k: k.get("created_at") or "", reverse=True)
        return str(candidates[0]["id"])

    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        if not provider.admin_key_ref:
            raise RuntimeError(
                "saas-anthropic-managed requires admin_key_ref pointing at the "
                "VW item the operator updates with the newly-created key value."
            )
        new_value = _resolve_ref(provider.admin_key_ref, None)
        print(
            f"[saas-anthropic-managed] reading key from VW item "
            f"'{(provider.admin_key_ref or '')[len('vw://'):]}' — "
            "ensure you pre-staged the NEW key value before running this rotation "
            "(ROTATOR_NO_VW=1 has no effect here; capture via `rbw edit` first)."
        )

        # Validate operator capture matches expected shape.
        if provider.value_pattern:
            import re
            if not re.match(provider.value_pattern, new_value):
                raise RuntimeError(
                    f"Captured value does not match value_pattern={provider.value_pattern!r}"
                )
        if provider.min_length and len(new_value) < provider.min_length:
            raise RuntimeError(
                f"Captured value length {len(new_value)} < min_length {provider.min_length}"
            )

        # Find the just-created key id via admin list. Newest active wins.
        admin = _resolve_ref(
            provider.revoke_admin_ref or "",
            "ANTHROPIC_ADMIN_KEY",
        )
        resp = _http(
            "GET",
            f"{ANTHROPIC_API_BASE}/v1/organizations/api_keys?limit=100&status=active",
            {"x-api-key": admin},
        )
        active = resp.get("data") or []
        if not active:
            raise RuntimeError(
                "Admin API list returned no active keys — operator did not create the new key, or admin token lacks list scope."
            )
        # Sort by created_at desc; newest first.
        active.sort(key=lambda k: k.get("created_at") or "", reverse=True)
        new_id = active[0].get("id")
        if not new_id:
            raise RuntimeError(f"Admin API key entry missing id: {active[0]!r}")
        return new_value, str(new_id)

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        if not old_key_id:
            # First-time migration from saas-anthropic ManualProvider — state
            # had no apikey id. Skip; subsequent rotations have it.
            return None
        # Synthetic ids from prior ManualProvider rotations (e.g.
        # "manual-sk-ant-api0-bba5ba") are not real Anthropic api key ids.
        # Skip them rather than 404 the engine.
        if not old_key_id.startswith("apikey_"):
            return None
        admin = _resolve_ref(
            provider.revoke_admin_ref or "",
            "ANTHROPIC_ADMIN_KEY",
        )
        try:
            _http(
                "POST",
                f"{ANTHROPIC_API_BASE}/v1/organizations/api_keys/{old_key_id}",
                {"x-api-key": admin},
                {"status": "inactive"},
            )
        except RuntimeError as e:
            if "404" in str(e):
                return None
            raise
        return None

    def identity_probe(self, provider: Provider, value: str) -> str | None:
        """Locate apikey id for a value by listing + best-effort prefix match.

        Anthropic's list endpoint does not return the full key; some
        responses include `partial_key_hint`. Best-effort.
        """
        if not value or not provider.revoke_admin_ref:
            return None
        try:
            admin = _resolve_ref(provider.revoke_admin_ref, "ANTHROPIC_ADMIN_KEY")
        except RuntimeError:
            return None
        try:
            resp = _http(
                "GET",
                f"{ANTHROPIC_API_BASE}/v1/organizations/api_keys?limit=100",
                {"x-api-key": admin},
            )
        except RuntimeError:
            return None
        prefix = value[:12]
        for item in resp.get("data") or []:
            partial = item.get("partial_key_hint") or item.get("key") or ""
            if partial and prefix and partial.startswith(prefix[:8]):
                return str(item.get("id")) if item.get("id") else None
        return None
