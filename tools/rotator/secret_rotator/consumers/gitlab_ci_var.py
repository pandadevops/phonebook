"""GitLab CI/CD project-scoped variable consumer.

Updates a single project variable via the GitLab REST API:
  PUT /api/v4/projects/:id/variables/:key

Token resolution (in order):
1. $GITLAB_TOKEN env (CI / non-interactive use)
2. Mac Keychain via `security find-internet-password -s <gitlab-host> -w`
3. raise — refuse to prompt; rotation flows must run with creds in env or
   a properly ACL'd Keychain item (see plan §5 step 1 for ACL fix).

GitLab base URL is hardcoded for the in-house atlas instance:
  https://gitlab.example.com

Override via $GITLAB_BASE_URL env var if pointing at gitlab.com or another
host. The path/query encoding follows GitLab spec — variable key is URL-
encoded once.

Defaults:
  masked   = True   (variable masked in CI logs; key must satisfy
                     GitLab's masking rules: ≥8 chars, no whitespace, etc.)
  protected = False (do NOT restrict to protected branches/tags by default
                     — that requires explicit consumer.protected = true)

Phase 4 verifies via separate `gitlab-var-present` verifier.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from secret_rotator._config import default_gitlab_base_url, default_gitlab_host, default_user_agent
from secret_rotator.schema import Consumer

log = logging.getLogger(__name__)

DEFAULT_BASE_URL = default_gitlab_base_url()
DEFAULT_UA = default_user_agent()


def _resolve_token(token_ref: str | None = None) -> str:
    # 1. Explicit token_ref on consumer: vw://item or bare vault item name
    if token_ref:
        item = token_ref[len("vw://"):] if token_ref.startswith("vw://") else token_ref
        out = subprocess.run(["rbw", "get", item], capture_output=True, text=True, check=False)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
        raise RuntimeError(
            f"GitLab token_ref '{token_ref}' unresolved via rbw (exit {out.returncode}): "
            f"{out.stderr.strip()[:120]}"
        )
    # 2. $GITLAB_TOKEN env
    env = os.environ.get("GITLAB_TOKEN")
    if env:
        return env
    # 3. Mac Keychain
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


def _http_json(method: str, url: str, headers: dict[str, str], body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    merged = {"User-Agent": DEFAULT_UA, **headers}
    req = urllib.request.Request(url, data=data, headers=merged, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            payload = r.read().decode()
    except urllib.error.HTTPError as e:
        # Error bodies MUST NOT reach callers: GitLab variable validation
        # failures can echo value fragments in the response message. The
        # code alone is enough for intent (404 fallback, 403 perm, etc).
        raise RuntimeError(f"GitLab API {method} {url} → {e.code}") from None
    if not payload:
        return {}
    try:
        return json.loads(payload)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"GitLab API {method} {url} returned non-JSON: {payload[:200]}") from e


def _get_existing(consumer: Consumer, base_url: str, token: str) -> dict | None:
    """GET the current project variable. Never returns or renders its value.

    Returns None when the variable does not exist (404) — first mint.
    Raises RuntimeError on other API errors only for genuinely unexpected
    conditions; callers that merely need hint flags call this under
    try/except and fall back to consumer-authored defaults.
    """
    base_url = base_url.rstrip("/")
    key_enc = urllib.parse.quote(consumer.gitlab_var_key, safe="")
    url = f"{base_url}/api/v4/projects/{consumer.gitlab_project_id}/variables/{key_enc}"
    headers = {"PRIVATE-TOKEN": token, "Content-Type": "application/json"}
    try:
        return _http_json("GET", url, headers)
    except RuntimeError as e:
        if "404" not in str(e):
            # Deliberately value-free message: _http_json embeds only the
            # GitLab error body, but strip any body fragment defensively.
            raise RuntimeError(f"GitLab API GET failed: {str(e).split(':')[0]}") from None
        return None


class GitlabCiVarConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> tuple[str, str]:
        if not consumer.gitlab_project_id or not consumer.gitlab_var_key:
            raise ValueError(
                "gitlab-ci-var consumer requires gitlab_project_id + gitlab_var_key"
            )

        base_url = os.environ.get("GITLAB_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
        key_enc = urllib.parse.quote(consumer.gitlab_var_key, safe="")
        url = f"{base_url}/api/v4/projects/{consumer.gitlab_project_id}/variables/{key_enc}"
        target_label = f"gitlab:{consumer.gitlab_project_id}/{consumer.gitlab_var_key}"

        if dry_run:
            return "skipped", target_label

        # PAN-492: apply consumer.value_template so the CI var written matches
        # the corresponding ssh_env entry that uses the same template (e.g.
        # DATABASE_URL = postgresql://user:{value}@host:5432/db). Without this,
        # rotator would store the bare password in the CI var while the
        # ssh_env file gets the full URL — half-rotation by template.
        rendered_value = new_value
        if consumer.value_template:
            rendered_value = consumer.value_template.replace("{value}", new_value)

        token = _resolve_token(consumer.token_ref)

        # Preserve existing masked/protected/environment_scope flags from GitLab
        # unless the consumer explicitly sets them (PAN-1147 deliverable). This
        # prevents a rotation from demoting a protected/masked var silently.
        existing = None
        try:
            existing = _get_existing(consumer, base_url, token)
        except RuntimeError as e:
            log.warning(
                "gitlab-ci-var: flag-preservation GET unreachable for %s — "
                "falling back to consumer-declared flags (%s)",
                target_label, e,
            )
        if consumer.gitlab_var_environment_scope:
            env_scope = consumer.gitlab_var_environment_scope
        elif existing is not None and existing.get("environment_scope", "*"):
            env_scope = existing.get("environment_scope")
        else:
            env_scope = "*"
        if "masked" in consumer.model_fields_set:
            masked = consumer.masked
        elif existing is not None and "masked" in existing:
            masked = bool(existing.get("masked"))
        else:
            masked = consumer.masked
        if "protected" in consumer.model_fields_set:
            protected = consumer.protected
        elif existing is not None and "protected" in existing:
            protected = bool(existing.get("protected"))
        else:
            protected = consumer.protected

        body = {
            "value": rendered_value,
            "masked": masked,
            "protected": protected,
        }
        if env_scope:
            body["environment_scope"] = env_scope

        headers = {"PRIVATE-TOKEN": token, "Content-Type": "application/json"}
        try:
            _http_json("PUT", url, headers, body)
        except RuntimeError as e:
            # 404 = variable doesn't exist yet (first rotation). Fall back to POST.
            if "404" not in str(e):
                raise
            create_url = (
                f"{base_url}/api/v4/projects/{consumer.gitlab_project_id}/variables"
            )
            create_body = {"key": consumer.gitlab_var_key, **body}
            _http_json("POST", create_url, headers, create_body)
        return "ok", target_label
