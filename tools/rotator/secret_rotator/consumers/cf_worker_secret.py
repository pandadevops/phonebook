"""cf_worker_secret consumer — PUT a Cloudflare Worker secret binding (PAN-1016).

Closes the gap that bit prod twice: wa-forward-secret rotations propagated to
VM2 (ssh_env) + vault, but the CF Worker `panda-cron-triggers` holds the same
secret as binding `WA_FORWARD_SECRET` and was invisible to the manifest —
2026-05-30 rotation left it stale → hourly :00/:05 403s on worker-api
/trigger-* until manual sync 2026-06-09 (PAN-1015).

API (proven 2026-06-09, see PAN-1015):
  PUT /accounts/{account_id}/workers/scripts/{script_name}/secrets
  body {"name": <binding>, "text": <secret>, "type": "secret_text"}

Guards before the PUT:
  1. exactly ONE account visible to the token (scoped token invariant) — the
     account_id is discovered, never configured, so a wrong/over-scoped token
     fails loudly instead of writing to the wrong account;
  2. script exists in the account — a typo'd script_name must not silently
     create a new secret namespace.

Secrets persist across wrangler code deploys — one PUT per rotation suffices.

ORDERING INVARIANT (vault-before-push): MUST appear AFTER the vw_entry
consumer (omada precedent) — a push failure leaves vault-new / worker-old,
recoverable, never a lockout.

Auth: scoped CF token via token_ref — env://VAR, vw://item, or a bare
phonebook key treated as the vault item name (rbw SoT). Never logged.
"""
from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request

from secret_rotator.schema import Consumer

CF_API_BASE = "https://api.cloudflare.com/client/v4"
DEFAULT_UA = "secret-rotator/0.1 (+https://gitlab.pandaops.dev/pandadevops/infra-manager)"


def _rbw_get(item: str) -> str:
    binary = os.environ.get("ROTATOR_VW_BIN") or "rbw"
    out = subprocess.run([binary, "get", item], capture_output=True, text=True, check=False)
    if out.returncode != 0:
        raise RuntimeError(f"rbw get '{item}' failed: {out.stderr.strip()}")
    v = out.stdout.strip()
    if not v:
        raise RuntimeError(f"rbw get '{item}' returned empty")
    return v


def _resolve_token(ref: str) -> str:
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"CF worker token env var '{var}' not set")
        return v
    if ref.startswith("vw://"):
        return _rbw_get(ref[len("vw://"):])
    # Bare phonebook key (ticket spec: `token_ref: cf-workers-cron-triggers`)
    # — the phonebook key IS the vault item name (rbw SoT invariant).
    return _rbw_get(ref)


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


class CfWorkerSecretConsumer:
    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> tuple[str, str]:
        script = consumer.script_name
        binding = consumer.binding
        token_ref = consumer.token_ref
        if not (script and binding and token_ref):
            return "fail", "cf_worker_secret requires script_name + binding + token_ref"

        label = f"cf-worker://{script}#{binding}"
        if dry_run:
            return "skipped", f"dry-run: would PUT secret {binding} on worker {script} via {token_ref}"

        try:
            token = _resolve_token(token_ref)
        except RuntimeError as e:
            return "fail", f"CF worker token unresolved ({token_ref}): {e}"

        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
        try:
            # Guard 1: exactly one visible account → discover account_id.
            accounts = _http_json("GET", f"{CF_API_BASE}/accounts", headers)
            result = accounts.get("result") or []
            if not accounts.get("success") or len(result) != 1:
                return "fail", (
                    f"expected exactly 1 visible CF account for scoped token, "
                    f"got {len(result)} (success={accounts.get('success')})"
                )
            account_id = result[0]["id"]

            # Guard 2: script must already exist — never create-by-typo.
            scripts = _http_json(
                "GET", f"{CF_API_BASE}/accounts/{account_id}/workers/scripts", headers
            )
            names = {s.get("id") for s in (scripts.get("result") or [])}
            if not scripts.get("success") or script not in names:
                return "fail", f"worker script '{script}' not found in account (have: {sorted(n for n in names if n)})"

            # PUT the secret. Persists across wrangler code deploys.
            put = _http_json(
                "PUT",
                f"{CF_API_BASE}/accounts/{account_id}/workers/scripts/{script}/secrets",
                headers,
                {"name": binding, "text": new_value, "type": "secret_text"},
            )
            if not put.get("success"):
                return "fail", f"CF secrets PUT success=false: {json.dumps(put.get('errors', []))[:300]}"
        except RuntimeError as e:
            return "fail", str(e)
        return "ok", label
