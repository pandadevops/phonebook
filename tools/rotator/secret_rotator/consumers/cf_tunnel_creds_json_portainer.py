"""cf_tunnel_creds_json_portainer consumer (finding #6).

Writes Cloudflare Tunnel creds.json into a running cloudflared container via
the Portainer API and restarts the container — for hosts where SSH is
intentionally blocked (Synology .240 / dreamfyre).

Pipeline:
  1. Resolve container name → container id via
     GET /api/endpoints/<eid>/docker/containers/json?filters={"name":["<name>"]}
  2. Build a single-file tar of creds.json (target basename derived from
     consumer.portainer_creds_path), PUT to
     /api/endpoints/<eid>/docker/containers/<cid>/archive?path=<dir>
  3. Restart the container via
     POST /api/endpoints/<eid>/docker/containers/<cid>/restart

The connector-token format mirrors cf_tunnel_creds_json (SSH variant): the
connector token is base64-URL-decoded into a JSON object with AccountTag /
TunnelID / TunnelSecret. cloudflared reads the file on restart.

Schema fields on Consumer (added in schema.py):
  portainer_base_url            e.g. https://192.168.0.240:9000
  portainer_endpoint_id         int — Portainer environment id
  portainer_container_name      container name (resolved to id at apply time)
  portainer_api_key_ref         vw://item holding the X-API-Key
  portainer_tls_verify          bool, default False (homelab self-signed)
  portainer_creds_path          in-container absolute path, e.g. /etc/cloudflared/creds.json

Failure modes:
  - container not found → fail (no restart attempted)
  - archive PUT non-2xx → fail (no restart attempted; file not written)
  - restart non-2xx → logged warning, returns ok (matches SSH-variant semantics:
    file IS written, container may need manual restart)
"""
from __future__ import annotations

import base64
import io
import json
import logging
import os
import posixpath
import ssl
import subprocess
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional, Tuple

from secret_rotator.schema import Consumer

log = logging.getLogger(__name__)

DEFAULT_UA = "secret-rotator/0.1 (+cf_tunnel_creds_json_portainer)"


def _rbw_password(item: str) -> str:
    out = subprocess.run(["rbw", "get", item], capture_output=True, text=True, check=False)
    if out.returncode != 0:
        raise RuntimeError(f"rbw get '{item}' failed: {out.stderr.strip()}")
    v = out.stdout.strip()
    if not v:
        raise RuntimeError(f"rbw get '{item}' returned empty")
    return v


def _resolve_api_key(consumer: Consumer) -> str:
    ref = consumer.portainer_api_key_ref or ""
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"Portainer X-API-Key env var '{var}' not set")
        return v
    if ref.startswith("vw://"):
        return _rbw_password(ref[len("vw://"):])
    raise RuntimeError(
        "cf_tunnel_creds_json_portainer requires portainer_api_key_ref=vw://item "
        "or env://VAR; got: " + repr(ref)
    )


def _ssl_ctx(verify: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http(
    method: str,
    base: str,
    path: str,
    headers: dict,
    *,
    body_bytes: Optional[bytes] = None,
    body_json: Optional[dict] = None,
    tls_verify: bool = False,
    timeout: int = 20,
) -> tuple[int, bytes]:
    if body_json is not None and body_bytes is not None:
        raise ValueError("_http: pick body_json or body_bytes, not both")
    data: Optional[bytes] = None
    merged = {"User-Agent": DEFAULT_UA, **headers}
    if body_json is not None:
        data = json.dumps(body_json).encode()
        merged.setdefault("Content-Type", "application/json")
    elif body_bytes is not None:
        data = body_bytes
        # Caller sets Content-Type (tar = application/x-tar)
    req = urllib.request.Request(
        f"{base.rstrip('/')}{path}", data=data, headers=merged, method=method,
    )
    ctx = _ssl_ctx(tls_verify)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        raise RuntimeError(
            f"Portainer {method} {path} → {e.code}: "
            f"{e.read().decode(errors='replace')[:300]}"
        ) from None


def _decode_connector_token(token: str) -> dict:
    """CF Tunnel connector tokens are base64url JSON. Same as cf_tunnel_creds_json."""
    pad = "=" * (-len(token) % 4)
    raw = base64.urlsafe_b64decode(token + pad)
    return json.loads(raw)


def _build_creds_tar(creds_basename: str, creds_bytes: bytes) -> bytes:
    """Build a single-file uncompressed tar with creds_basename → creds_bytes."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo(name=creds_basename)
        info.size = len(creds_bytes)
        info.mode = 0o600
        info.mtime = int(time.time())
        tar.addfile(info, io.BytesIO(creds_bytes))
    return buf.getvalue()


def _resolve_container_id(
    base: str, endpoint_id: int, name: str, headers: dict, tls_verify: bool
) -> str:
    """GET /api/endpoints/<eid>/docker/containers/json?filters={"name":[name]}"""
    filters = json.dumps({"name": [name]})
    qs = urllib.parse.urlencode({"all": "true", "filters": filters})
    status, body = _http(
        "GET", base, f"/api/endpoints/{endpoint_id}/docker/containers/json?{qs}",
        headers, tls_verify=tls_verify,
    )
    if status != 200:
        raise RuntimeError(f"Portainer containers/json non-200: {status}")
    items = json.loads(body) if body else []
    # Docker filter "name" is substring + prefix-matched; verify exact match.
    matches = []
    for c in items:
        names = c.get("Names") or []
        # Docker container names are stored with leading "/"
        stripped = [n.lstrip("/") for n in names]
        if name in stripped:
            matches.append(c)
    if not matches:
        raise RuntimeError(
            f"container '{name}' not found on endpoint {endpoint_id} "
            f"(filter returned {len(items)} candidates)"
        )
    if len(matches) > 1:
        raise RuntimeError(
            f"container '{name}' ambiguous on endpoint {endpoint_id}: "
            f"{len(matches)} exact-name matches"
        )
    cid = matches[0].get("Id")
    if not cid:
        raise RuntimeError(f"container '{name}' resolved but Id missing")
    return cid


class CfTunnelCredsJsonPortainerConsumer:
    def apply(
        self, consumer: Consumer, new_value: str, dry_run: bool = False
    ) -> Tuple[str, str]:
        # Required fields
        base = consumer.portainer_base_url
        eid = consumer.portainer_endpoint_id
        cname = consumer.portainer_container_name
        creds_path = consumer.portainer_creds_path
        if not base or not eid or not cname or not creds_path:
            raise ValueError(
                "cf_tunnel_creds_json_portainer requires portainer_base_url + "
                "portainer_endpoint_id + portainer_container_name + portainer_creds_path"
            )
        if not posixpath.isabs(creds_path):
            raise ValueError(
                f"portainer_creds_path must be absolute; got {creds_path!r}"
            )

        target_label = (
            f"cf-tunnel-creds-json-portainer:"
            f"endpoint={eid}:container={cname}#{creds_path}"
        )

        if dry_run:
            return "skipped", f"dry-run: would update {target_label}"

        tls_verify = bool(consumer.portainer_tls_verify) if consumer.portainer_tls_verify is not None else False
        api_key = _resolve_api_key(consumer)
        headers = {"X-API-Key": api_key}

        # Build creds.json from connector token
        creds_obj = _decode_connector_token(new_value)
        creds_bytes = json.dumps(creds_obj).encode()

        # Resolve container id
        cid = _resolve_container_id(base, eid, cname, headers, tls_verify)

        # PUT tar archive — target dir + basename derived from creds_path
        target_dir = posixpath.dirname(creds_path)
        target_basename = posixpath.basename(creds_path)
        tar_bytes = _build_creds_tar(target_basename, creds_bytes)
        qs = urllib.parse.urlencode({"path": target_dir})
        status, _ = _http(
            "PUT", base,
            f"/api/endpoints/{eid}/docker/containers/{cid}/archive?{qs}",
            {**headers, "Content-Type": "application/x-tar"},
            body_bytes=tar_bytes,
            tls_verify=tls_verify,
        )
        # Docker returns 200 on archive PUT success
        if status not in (200, 204):
            raise RuntimeError(
                f"Portainer archive PUT non-2xx: status={status} "
                f"target={target_label}"
            )

        # Restart container (warning-only on failure, matches SSH consumer)
        try:
            r_status, _ = _http(
                "POST", base,
                f"/api/endpoints/{eid}/docker/containers/{cid}/restart",
                headers, tls_verify=tls_verify,
            )
            if r_status not in (204, 200):
                log.warning(
                    "cf_tunnel_creds_json_portainer: restart returned %s for %s "
                    "(file written; manual restart may be needed)",
                    r_status, target_label,
                )
        except RuntimeError as e:
            log.warning(
                "cf_tunnel_creds_json_portainer: restart failed for %s: %s "
                "(file written; manual restart may be needed)",
                target_label, e,
            )

        return "ok", target_label
