"""GitLab CE Personal Access Token provider (saas-gitlab).

Issues a new PAT via /api/v4/personal_access_tokens and revokes the old PAT
by id via DELETE /api/v4/personal_access_tokens/:id. Mirrors CloudflareProvider:
admin token (the "rotation key") is read from VW or env, not the PAT being
rotated, so a leaked PAT cannot self-revoke incorrectly.

The new token VALUE is returned only once on creation; rotator hands it
straight to consumers. State file records key_id (PAT id, integer), never
the value.

Schema fields (all live on Provider):
  admin_key_ref         vw://item-name | env://VAR  — admin PAT (api scope)
  key_name              human-readable name embedded in token name
  gitlab_base_url       optional; defaults to configured gitlab_base_url
  gitlab_user_id        optional; if set, creates user-scoped PAT via admin
                        endpoint (/users/:user_id/personal_access_tokens).
                        If unset, uses /personal_access_tokens (self).
  scopes                list[str]; defaults to ["api"]
  expires_in_days       optional; sets expires_at = today + N days
"""
from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.request
from datetime import date, timedelta
from typing import Any

from secret_rotator._config import default_gitlab_base_url
from secret_rotator.schema import Provider

DEFAULT_UA = "secret-rotator/0.1 (+gitlab-pat)"


def _resolve_admin_key(provider: Provider) -> str:
    ref = provider.admin_key_ref or ""
    if ref.startswith("env://"):
        var = ref[len("env://"):]
        v = os.environ.get(var)
        if not v:
            raise RuntimeError(f"GitLab admin key env var '{var}' not set")
        return v
    if ref.startswith("vw://"):
        item = ref[len("vw://"):]
        out = subprocess.run(
            ["rbw", "get", item],
            capture_output=True, text=True, check=False,
        )
        if out.returncode != 0:
            raise RuntimeError(f"rbw get '{item}' failed: {out.stderr.strip()}")
        v = out.stdout.strip()
        if not v:
            raise RuntimeError(f"rbw get '{item}' returned empty")
        return v
    fallback = os.environ.get("GITLAB_ADMIN_TOKEN")
    if not fallback:
        raise RuntimeError(
            "GitLab admin token unresolved. Set provider.admin_key_ref to "
            "vw://item or env://VAR, or export GITLAB_ADMIN_TOKEN."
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
        raise RuntimeError(f"GitLab API {method} {url} → {e.code}: {body_text[:300]}") from None
    if not payload:
        return {}
    try:
        return json.loads(payload)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"GitLab API {method} {url} returned non-JSON: {payload[:200]}") from e


class GitlabPatProvider:
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        admin = _resolve_admin_key(provider)
        base = (getattr(provider, "gitlab_base_url", None) or default_gitlab_base_url()).rstrip("/")
        scopes = getattr(provider, "scopes", None) or ["api"]
        user_id = getattr(provider, "gitlab_user_id", None)
        # Token name embeds rotator + timestamp for human audit; non-secret.
        from datetime import datetime, timezone
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = f"rotator-{provider.key_name or 'pat'}-{ts}"
        body: dict[str, Any] = {"name": name, "scopes": scopes}
        if getattr(provider, "expires_in_days", None):
            body["expires_at"] = (date.today() + timedelta(days=provider.expires_in_days)).isoformat()
        if user_id:
            url = f"{base}/api/v4/users/{user_id}/personal_access_tokens"
        else:
            url = f"{base}/api/v4/personal_access_tokens"
        resp = _http("POST", url, {"PRIVATE-TOKEN": admin}, body)
        token_id = resp.get("id")
        token_val = resp.get("token")
        if not token_id or not token_val:
            raise RuntimeError(f"GitLab create PAT response missing id/token: keys={list(resp.keys())}")
        return token_val, str(token_id)

    def identity_probe(self, provider: Provider, value: str) -> str | None:
        """Return PAT id for a token, or None on probe failure (used pre-rotate)."""
        if not value:
            return None
        base = (getattr(provider, "gitlab_base_url", None) or default_gitlab_base_url()).rstrip("/")
        try:
            resp = _http(
                "GET",
                f"{base}/api/v4/personal_access_tokens/self",
                {"PRIVATE-TOKEN": value},
            )
        except RuntimeError:
            return None
        tid = resp.get("id")
        return str(tid) if tid else None

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        if not old_key_id:
            return None
        admin = _resolve_admin_key(provider)
        base = (getattr(provider, "gitlab_base_url", None) or default_gitlab_base_url()).rstrip("/")
        try:
            _http(
                "DELETE",
                f"{base}/api/v4/personal_access_tokens/{old_key_id}",
                {"PRIVATE-TOKEN": admin},
            )
        except RuntimeError as e:
            if "404" in str(e):
                return None
            raise
        return None


class GitlabRunnerTokenProvider:
    """Rotate GitLab CI runner authentication token (glrt-*) via re-register.

    History: prior impl used POST /api/v4/runners/:id/reset_authentication_token.
    On current GitLab CE that endpoint returns a 61-char glrt- value that fails
    POST /api/v4/runners/verify (finding #4 / 2026-06-15 rotator session). The
    re-register flow below sidesteps that bug.

    Flow:
      create_new_value:
        POST /api/v4/user/runners with runner_type + project_id/group_id +
        description + tag_list + run_untagged + locked. Returns a fresh
        runner with a valid glrt- token. The new runner id is returned as
        the key_id; the engine writes it back to manifest so subsequent
        revoke calls target it.
      revoke_old:
        DELETE /api/v4/runners/<old_key_id>. Idempotent on 404 (already gone).

    Caveat: a new runner ID is minted on every rotation. Consumers that
    update config.toml by runner_id will target a stale block until the
    consumer is updated to match by description. Tracked as follow-up.

    Schema fields:
      admin_key_ref               vw://item | env://VAR — admin PAT (api scope)
      gitlab_base_url             optional
      gitlab_runner_id            OLD runner id — DELETEd by revoke_old after first rotation
      gitlab_runner_type          "project_type" | "group_type" | "instance_type"
      gitlab_project_id           required for project_type
      gitlab_group_id             required for group_type
      gitlab_runner_description   human label (matches config.toml [[runners]] name)
      gitlab_runner_tags          list[str] tag_list
      gitlab_runner_locked        bool, default True
      gitlab_runner_run_untagged  bool, default False
      gitlab_runner_paused        bool, default False
    """

    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        admin = _resolve_admin_key(provider)
        base = (getattr(provider, "gitlab_base_url", None) or default_gitlab_base_url()).rstrip("/")

        runner_type = getattr(provider, "gitlab_runner_type", None) or "project_type"
        description = getattr(provider, "gitlab_runner_description", None) or provider.key_name or "rotator-managed"
        tags = getattr(provider, "gitlab_runner_tags", None) or []
        body: dict[str, Any] = {
            "runner_type": runner_type,
            "description": description,
            "tag_list": tags,
            "run_untagged": bool(getattr(provider, "gitlab_runner_run_untagged", False)),
            "locked": bool(getattr(provider, "gitlab_runner_locked", True)),
            "paused": bool(getattr(provider, "gitlab_runner_paused", False)),
        }
        if runner_type == "project_type":
            pid = getattr(provider, "gitlab_project_id", None)
            if not pid:
                raise RuntimeError("saas-gitlab-runner: project_type requires gitlab_project_id")
            body["project_id"] = pid
        elif runner_type == "group_type":
            gid = getattr(provider, "gitlab_group_id", None)
            if not gid:
                raise RuntimeError("saas-gitlab-runner: group_type requires gitlab_group_id")
            body["group_id"] = gid

        url = f"{base}/api/v4/user/runners"
        resp = _http("POST", url, {"PRIVATE-TOKEN": admin}, body)
        token_val = resp.get("token")
        new_id = resp.get("id")
        if not token_val or not new_id:
            raise RuntimeError(
                f"GitLab POST /user/runners response missing token or id: keys={list(resp.keys())}"
            )
        return token_val, str(new_id)

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        if not old_key_id:
            return None
        admin = _resolve_admin_key(provider)
        base = (getattr(provider, "gitlab_base_url", None) or default_gitlab_base_url()).rstrip("/")
        try:
            _http("DELETE", f"{base}/api/v4/runners/{old_key_id}", {"PRIVATE-TOKEN": admin})
        except RuntimeError as e:
            if "404" in str(e):
                return None  # already gone
            raise
        return None
