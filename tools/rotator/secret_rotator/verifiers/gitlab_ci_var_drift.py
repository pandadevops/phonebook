"""gitlab-var-drift verifier — read-only value-hash comparison (PAN-1147).

Detects the 2026-09-09 failure class: a rotation updated the rbw SoT but the
GitLab CI/CD variable kept the stale value, so CI deploys authenticated with
the old credential (28P01 / CF tunnel 401 on speak-friend staging).

Modes (check()):
  post-rotation — new_value given: hash(GitLab var) vs hash(new_value).
  drift-only    — new_value=None: hash(GitLab var) vs hash(rbw SoT via
                  verify.sot_vault_ref), rendered through verify.value_template
                  when set. Never writes.

No-leak contract: values only flow memory→memory; returned detail strings are
constant phrases (["ok"] / "drift: <side>s differ" / "unreadable: masked" /
"http <n>") — never plaintext, length, or digest of the compared values.

URL convention matches gitlab-var-present: "<project_id>/<var_key>".
Token resolution mirrors that verifier: verify.token_ref (rbw) → $GITLAB_TOKEN
→ Mac Keychain. The live GitLab CE at gitlab.pandaops.dev returns the real
value for masked variables via this API path (verified 2026-09-09 GET project
10 — the codebase docstring in verifiers/gitlab.py claiming otherwise predates
this instance's CE version); if a future GitLab version or a proxy hides
values, this verifier reports "unreadable: masked" and fail-closes.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from secret_rotator.schema import Verify

DEFAULT_BASE_URL = "https://gitlab.pandaops.dev"
DEFAULT_UA = "secret-rotator/0.1 (+https://gitlab.pandaops.dev/pandadevops/infra-manager)"

_HIDDEN_MARKERS = ("***",)

DRIFT = "drift: GitLab var value differs from expected"
UNREADABLE = "unreadable: masked"


def _resolve_token(token_ref: str | None = None) -> str:
    if token_ref:
        item = token_ref[len("vw://"):] if token_ref.startswith("vw://") else token_ref
        out = subprocess.run(["rbw", "get", item], capture_output=True, text=True, check=False)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
        raise RuntimeError(
            f"GitLab drift-verify token_ref '{token_ref}' unresolved via rbw (exit {out.returncode})"
        )
    env = os.environ.get("GITLAB_TOKEN")
    if env:
        return env
    out = subprocess.run(
        ["security", "find-internet-password", "-s", "gitlab.pandaops.dev", "-w"],
        capture_output=True,
        text=True,
        check=False,
    )
    if out.returncode == 0 and out.stdout.strip():
        return out.stdout.strip()
    raise RuntimeError(
        "GitLab token unresolved (set verify.token_ref, $GITLAB_TOKEN, or fix Keychain ACL)."
    )


def _resolve_sot_value(sot_vault_ref: str) -> str:
    item = sot_vault_ref[len("vw://"):] if sot_vault_ref.startswith("vw://") else sot_vault_ref
    out = subprocess.run(["rbw", "get", item], capture_output=True, text=True, check=False)
    if out.returncode == 0 and out.stdout.strip():
        return out.stdout.strip()
    raise RuntimeError(f"drift SoT value unresolved via rbw (item '{item}', exit {out.returncode})")


def _get_var_value(base: str, project_id: str, var_key: str, token: str, timeout: int) -> str:
    key_enc = urllib.parse.quote(var_key, safe="")
    url = f"{base}/api/v4/projects/{project_id}/variables/{key_enc}"
    req = urllib.request.Request(
        url,
        headers={"PRIVATE-TOKEN": token, "User-Agent": DEFAULT_UA},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            payload = r.read().decode()
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"http {e.code}") from None
    except Exception as e:
        raise RuntimeError(f"request error: {type(e).__name__}") from e
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as e:
        raise RuntimeError("non-json response") from e
    return data.get("value") or ""


def _expected_hash(value: str, value_template: str | None) -> str:
    rendered = value
    if value_template and "{value}" in value_template:
        rendered = value_template.replace("{value}", value)
    return hashlib.sha256(rendered.encode()).hexdigest()


class GitlabCiVarDriftVerifier:
    def check(
        self,
        verify: Verify | None,
        new_value: str | None = None,
    ) -> tuple[str, str | None]:
        if not verify or not verify.url:
            return "fail", "verify.url required (project_id/var_key)"
        if "/" not in verify.url:
            return "fail", "verify.url must be 'project_id/var_key'"
        project_id, var_key = verify.url.split("/", 1)
        base = os.environ.get("GITLAB_BASE_URL", DEFAULT_BASE_URL).rstrip("/")

        if new_value is not None:
            expected = new_value
        elif verify.sot_vault_ref:
            try:
                expected = _resolve_sot_value(verify.sot_vault_ref)
            except RuntimeError as e:
                return "fail", str(e)
        else:
            return "fail", "drift needs new_value or verify.sot_vault_ref"

        try:
            token = _resolve_token(verify.token_ref)
        except RuntimeError as e:
            return "fail", str(e)

        try:
            actual = _get_var_value(base, project_id, var_key, token, verify.timeout_sec)
        except RuntimeError as e:
            return "fail", str(e)

        if not actual or actual in _HIDDEN_MARKERS:
            return "fail", UNREADABLE
        if _expected_hash(expected, verify.value_template) == hashlib.sha256(actual.encode()).hexdigest():
            return "ok", None
        return "fail", DRIFT
