"""vault_kv consumer — update a HashiCorp Vault KV-v2 secret (PAN-1106).

Writes a single field in a KV-v2 secret via the Vault HTTP API:
  PATCH /v1/{mount}/data/{path}  (KV-v2 patch — merge; creates a new version)

If the server does not support PATCH (returns 405), falls back to:
  PUT /v1/{mount}/data/{path}    (full write; pre-reads existing fields to
                                  avoid wiping sibling keys on non-PATCH Vault)

Auth:
  vault_token_ref on the consumer resolved in priority order:
    env://VAR  →  os.environ[VAR]
    vw://item  →  rbw get item
    bare str   →  rbw get str  (phonebook SoT invariant)
  Token is never logged or echoed.

Readback:
  GET /v1/{mount}/data/{path}  → asserts data.data[vault_field] == new_value.
  Mismatch returns ("fail", …).

Required consumer fields:
  vault_addr       e.g. https://vault.example.com:8200
  vault_path       KV path WITHOUT mount prefix, e.g. pandaops/anthropic-key
  vault_field      field name inside the secret, e.g. value
  vault_token_ref  env://VAR | vw://item | bare rbw item name

Optional consumer fields:
  vault_mount      KV-v2 mount name (default: "secret")
  vault_tls_verify bool — default True; set False for self-signed homelab CAs

Dry-run:
  Returns ("skipped", target_label) with no network I/O.
"""
from __future__ import annotations

import json
import os
import ssl
import subprocess
import urllib.error
import urllib.request
from typing import Tuple

from secret_rotator.schema import Consumer

DEFAULT_UA = "secret-rotator/0.1 (+https://gitlab.pandaops.dev/pandadevops/infra-manager)"
DEFAULT_MOUNT = "secret"


def _rbw_get(item: str) -> str:
    binary = os.environ.get("ROTATOR_VW_BIN") or "rbw"
    out = subprocess.run([binary, "get", item], capture_output=True, text=True, check=False)
    if out.returncode != 0:
        raise RuntimeError(
            f"rbw get '{item}' failed (exit {out.returncode}): {out.stderr.strip()[:200]}"
        )
    v = out.stdout.strip()
    if not v:
        raise RuntimeError(f"rbw get '{item}' returned empty value")
    return v


def _resolve_token(ref: str) -> str:
    """Resolve vault_token_ref to the actual Vault token string."""
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"vault_token_ref env var '{var}' is not set")
        return v
    if ref.startswith("vw://"):
        return _rbw_get(ref[len("vw://"):])
    # Bare phonebook key → rbw vault item name (SoT invariant).
    return _rbw_get(ref)


def _make_ssl_ctx(tls_verify: bool) -> ssl.SSLContext | None:
    if not tls_verify:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return None  # urllib uses system CAs by default


def _http(
    method: str,
    url: str,
    headers: dict[str, str],
    body: dict | None = None,
    tls_verify: bool = True,
) -> tuple[int, dict]:
    """Perform a JSON HTTP request; return (status_code, parsed_json_body).

    404 and 405 are returned as (code, {}) for caller branching.
    Other non-2xx statuses raise RuntimeError.
    """
    data = json.dumps(body).encode() if body is not None else None
    merged = {"User-Agent": DEFAULT_UA, "Content-Type": "application/json", **headers}
    req = urllib.request.Request(url, data=data, headers=merged, method=method)
    ctx = _make_ssl_ctx(tls_verify)
    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
            raw = r.read().decode()
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        if e.code in (404, 405):
            parsed: dict = {}
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = {"_raw": raw[:200]}
            return e.code, parsed
        raise RuntimeError(
            f"Vault API {method} {url} → HTTP {e.code}: {raw[:300]}"
        ) from None
    parsed: dict = {}
    if raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Vault API {method} {url} returned non-JSON: {raw[:200]}"
            ) from exc
    return status, parsed


class VaultKvConsumer:
    """Update a single field in a HashiCorp Vault KV-v2 secret."""

    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> Tuple[str, str]:
        # --- Required field validation ---
        missing = [
            f for f in ("vault_addr", "vault_path", "vault_field", "vault_token_ref")
            if not getattr(consumer, f, None)
        ]
        if missing:
            return "fail", f"vault_kv consumer missing required field(s): {', '.join(missing)}"

        addr = consumer.vault_addr.rstrip("/")  # type: ignore[union-attr]
        mount = (consumer.vault_mount or DEFAULT_MOUNT).strip("/")
        path = consumer.vault_path.lstrip("/")  # type: ignore[union-attr]
        field = consumer.vault_field  # type: ignore[union-attr]
        token_ref = consumer.vault_token_ref  # type: ignore[union-attr]
        tls_verify = (
            consumer.vault_tls_verify
            if consumer.vault_tls_verify is not None
            else True
        )

        data_url = f"{addr}/v1/{mount}/data/{path}"
        target_label = f"vault-kv://{mount}/{path}#{field}"

        if dry_run:
            return "skipped", f"dry-run: would write {target_label} via {token_ref}"

        # --- Resolve token ---
        try:
            token = _resolve_token(token_ref)
        except RuntimeError as e:
            return "fail", f"vault_token_ref unresolved ({token_ref}): {e}"

        headers = {"X-Vault-Token": token}

        # --- Write: try PATCH (KV-v2 merge), fall back to PUT ---
        try:
            status, resp = _http(
                "PATCH",
                data_url,
                headers,
                body={"data": {field: new_value}},
                tls_verify=tls_verify,
            )
            if status == 405:
                # PATCH not supported — full PUT with pre-read to preserve siblings.
                existing: dict = {}
                get_status, get_resp = _http(
                    "GET", data_url, headers, tls_verify=tls_verify
                )
                if get_status == 200:
                    existing = get_resp.get("data", {}).get("data", {})
                elif get_status != 404:
                    return "fail", (
                        f"vault_kv GET {data_url} returned unexpected status {get_status}"
                    )
                existing[field] = new_value
                status, resp = _http(
                    "PUT",
                    data_url,
                    headers,
                    body={"data": existing},
                    tls_verify=tls_verify,
                )
            if status not in (200, 204):
                return "fail", (
                    f"vault_kv write {data_url} returned status {status}: {str(resp)[:200]}"
                )
        except RuntimeError as e:
            return "fail", str(e)

        # --- Readback assert ---
        try:
            rb_status, rb_resp = _http("GET", data_url, headers, tls_verify=tls_verify)
        except RuntimeError as e:
            return "fail", f"vault_kv readback GET failed: {e}"
        if rb_status != 200:
            return "fail", f"vault_kv readback returned status {rb_status}"
        got = rb_resp.get("data", {}).get("data", {}).get(field)
        if got != new_value:
            return (
                "fail",
                f"vault_kv readback mismatch for field '{field}' — write may not have persisted",
            )

        return "ok", target_label
