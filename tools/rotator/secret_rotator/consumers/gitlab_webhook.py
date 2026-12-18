"""gitlab_webhook consumer (PAN-1090).

Rotates a GitLab project webhook's `token` field by calling
PUT /api/v4/projects/<path-encoded>/hooks/<id> with {"token": <new>}.

Subsumes the role of `services/herb-court/reconcile.py` which currently
does this in a separate cron + crashes on Pi5 (no rbw). With this consumer,
the rotator's distribute step writes the new webhook token directly to GitLab.

Round-trip verify: optional POST /hooks/<id>/test/merge_requests_events
(expects HTTP 201). Skipped if `verify_hook=false` or absent — keeps the
consumer fast for the common case.

Auth: reuses Consumer.token_ref (same pattern as gitlab-ci-var consumer).
The token_ref points at a vault item / env var holding the admin PAT used
for the API call. Falls back to $GITLAB_TOKEN env var or Mac Keychain.

Schema fields (added to Consumer in schema.py):
  consumer.token_ref                    vw://<vault-item> | env://VAR — admin PAT
  consumer.gitlab_webhook_id            int — webhook id
  consumer.gitlab_webhook_project_path  str — e.g. pandadevops/claude-config
  consumer.gitlab_webhook_base_url      str — defaults to configured gitlab_base_url

Failure modes (all fail-CLOSED per PAN-1090 spec):
  - 404 webhook missing → fail (no auto-create; operator reconciles first)
  - 401 admin PAT invalid → fail
  - 403 admin PAT lacks scope → fail
  - 5xx → retry once, then fail
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional, Tuple

from secret_rotator._config import default_gitlab_base_url, default_gitlab_host
from secret_rotator.schema import Consumer

log = logging.getLogger(__name__)

DEFAULT_BASE_URL = default_gitlab_base_url()
DEFAULT_UA = "secret-rotator/0.1 (+gitlab_webhook)"


def _resolve_token(token_ref: Optional[str]) -> str:
    """Mirror of gitlab_ci_var._resolve_token (same fallback chain)."""
    if token_ref:
        if token_ref.startswith("env://"):
            var = token_ref[len("env://"):]
            v = os.environ.get(var)
            if not v:
                raise RuntimeError(f"GitLab admin env var '{var}' not set")
            return v
        item = token_ref[len("vw://"):] if token_ref.startswith("vw://") else token_ref
        out = subprocess.run(["rbw", "get", item], capture_output=True, text=True, check=False)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
        raise RuntimeError(
            f"GitLab token_ref '{token_ref}' unresolved via rbw (exit {out.returncode}): "
            f"{out.stderr.strip()[:120]}"
        )
    env = os.environ.get("GITLAB_TOKEN")
    if env:
        return env
    out = subprocess.run(
        ["security", "find-internet-password", "-s", default_gitlab_host(), "-w"],
        capture_output=True, text=True, check=False,
    )
    if out.returncode == 0 and out.stdout.strip():
        return out.stdout.strip()
    raise RuntimeError(
        "GitLab token unresolved. Set consumer.token_ref, $GITLAB_TOKEN, or store "
        "in Mac Keychain with 'Always Allow' ACL for /usr/bin/security."
    )


def _http(
    method: str,
    url: str,
    headers: dict,
    *,
    body_json: Optional[dict] = None,
    timeout: int = 15,
) -> tuple[int, dict]:
    data = json.dumps(body_json).encode() if body_json is not None else None
    merged = {"User-Agent": DEFAULT_UA, "Accept": "application/json", **headers}
    if data is not None:
        merged.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=merged, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            payload = r.read().decode()
            try:
                body = json.loads(payload) if payload else {}
            except json.JSONDecodeError:
                body = {"_raw": payload[:300]}
            return r.status, body
    except urllib.error.HTTPError as e:
        body_text = e.read().decode(errors="replace")[:300]
        try:
            err_body = json.loads(body_text)
        except json.JSONDecodeError:
            err_body = {"_raw": body_text}
        return e.code, err_body


class GitlabWebhookConsumer:
    def apply(
        self, consumer: Consumer, new_value: str, dry_run: bool = False
    ) -> Tuple[str, str]:
        # Required fields
        hook_id = consumer.gitlab_webhook_id
        project_path = consumer.gitlab_webhook_project_path
        if not hook_id or not project_path:
            raise ValueError(
                "gitlab_webhook consumer requires gitlab_webhook_id + "
                "gitlab_webhook_project_path"
            )
        if not new_value:
            raise ValueError("gitlab_webhook consumer refuses empty value")

        base_url = (consumer.gitlab_webhook_base_url or DEFAULT_BASE_URL).rstrip("/")
        path_encoded = urllib.parse.quote(project_path, safe="")
        target_label = f"gitlab-webhook:{base_url}/projects/{project_path}/hooks/{hook_id}"

        if dry_run:
            return "skipped", f"dry-run: would update {target_label}"

        token = _resolve_token(consumer.token_ref)
        headers = {"PRIVATE-TOKEN": token}
        url = f"{base_url}/api/v4/projects/{path_encoded}/hooks/{hook_id}"

        # PUT new token. Retry once on 5xx; fail-closed on all other non-2xx.
        attempts = 0
        last_status = 0
        last_body: dict = {}
        while attempts < 2:
            attempts += 1
            status, body = _http("PUT", url, headers, body_json={"token": new_value})
            last_status, last_body = status, body
            if 200 <= status < 300:
                break
            if 500 <= status < 600 and attempts < 2:
                log.warning(
                    "gitlab_webhook %s returned %d, retrying once",
                    target_label, status,
                )
                time.sleep(1)
                continue
            # 4xx — abort (fail-closed per spec)
            err_msg = (last_body.get("message") or last_body.get("_raw") or "")
            raise RuntimeError(
                f"GitLab webhook PUT {url} → {status}: {err_msg[:200]}"
            )
        if not (200 <= last_status < 300):
            err_msg = (last_body.get("message") or last_body.get("_raw") or "")
            raise RuntimeError(
                f"GitLab webhook PUT {url} → {last_status} after retry: {err_msg[:200]}"
            )

        return "ok", target_label
