"""Manual / human-driven provider.

Generic provider for any rotation that requires a human to fetch the new
value from a SaaS UI (BotFather, OpenAI dashboard, Anthropic console,
Google OAuth, n8n, Render, generic manual). The rotator does NOT issue
the new value itself — it prompts the operator via `pin` (pinentry-mac)
and reads stdin from the dialog.

Wired in providers/__init__.py for kinds:
  manual, saas-telegram, saas-openai, saas-anthropic,
  saas-google-oauth, saas-n8n, saas-render

Returned key_id is a non-secret label suitable for state-file tracking:
- saas-telegram → BotFather-style numeric bot id parsed from token prefix
  (`<digits>:...` → digits). If parse fails, falls back to first 6 chars.
- everything else → first 6 chars of the new value (token prefix).

Revoke is a no-op for manual provider — the operator handles revocation
in the upstream SaaS UI as part of the rotation workflow.

Validation (Phase 6.5.1, post bad rotation 2026-05-01):
- key_name REQUIRED — prompt text must name the secret unambiguously
- min_length floor — defaults to provider-kind sensible minimum, manifest
  may raise via provider.min_length
- value_pattern regex — manifest may declare format (e.g. `^postgres://`
  for db classification); enforced after capture
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess

from secret_rotator.schema import Provider

# Sane per-kind minimum lengths. Manifest provider.min_length overrides.
DEFAULT_MIN_LEN = {
    "saas-telegram": 35,         # bot tokens are `<id>:<35-char body>`
    "saas-openai": 40,           # sk-... ~50 chars
    "saas-anthropic": 40,        # sk-ant-... ~95 chars
    "saas-google-oauth": 24,     # GOCSPX-... ~28 chars
    "saas-n8n": 100,             # JWT
    "saas-render": 40,           # rnd_... ~38 chars
    "saas-sentry": 60,           # sntrys_... base64 payload ~80 chars
    "manual": 16,                # generic floor
}

# Human-friendly platform labels for the pinentry dialog title. Keeps
# operators oriented when multiple rotations run back-to-back.
KIND_LABELS = {
    "manual": "Manual Secret",
    "saas-telegram": "Telegram BotFather",
    "saas-openai": "OpenAI API",
    "saas-anthropic": "Anthropic API",
    "saas-google-oauth": "Google OAuth",
    "saas-n8n": "n8n",
    "saas-render": "Render",
    "saas-sentry": "Sentry API",
}

# Default upstream URL to surface in dialog when manifest doesn't override.
DEFAULT_UPSTREAM = {
    "saas-telegram": "telegram.org → @BotFather → /token",
    "saas-openai": "https://platform.openai.com/api-keys",
    "saas-anthropic": "https://console.anthropic.com/settings/keys",
    "saas-google-oauth": "https://console.cloud.google.com/apis/credentials",
    "saas-n8n": "n8n UI → Settings → API",
    "saas-render": "https://dashboard.render.com",
    "saas-sentry": "https://sentry.io/settings/account/api/auth-tokens/",
}


def _pin_prompt(title: str, description: str) -> str:
    """Prompt for a secret via `pin` (pinentry-mac wrapper).

    Returns the entered value as a stripped string. Raises RuntimeError
    if `pin` is missing or the dialog is cancelled.
    """
    if shutil.which("pin") is None:
        raise RuntimeError(
            "pin not on PATH. Install via docs/security/secret-capture.md "
            "(pinentry-mac wrapper) or pre-set the value via env."
        )
    env = {**os.environ, "PIN_TITLE": title, "PIN_DESC": description}
    out = subprocess.run(
        ["pin", title, description],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    if out.returncode != 0:
        raise RuntimeError(
            f"pin dialog cancelled or failed (rc={out.returncode}): "
            f"{out.stderr.strip()[:200]}"
        )
    value = out.stdout.strip()
    if not value:
        raise RuntimeError("pin returned empty value")
    # pinentry-mac truncates pasted input at 255 chars (Assuan line-length
    # limit). Secrets longer than that (e.g. n8n JWTs ~289 chars) silently
    # arrive cut off → distribute writes a broken value → verify 401. A value
    # at exactly the 255 boundary is almost certainly truncated; refuse it and
    # route the operator to the no-limit capture path. (2026-05-29 incident.)
    if len(value) == 255:
        raise RuntimeError(
            "pin returned a value of exactly 255 chars — pinentry-mac truncates "
            "at its 255-char Assuan buffer limit, so this is almost certainly a "
            "CUT-OFF secret (common for JWTs >255 chars). Do NOT use it. Capture "
            "the full value without the limit:\n"
            "  pbpaste | EDITOR='cp /dev/stdin' rbw edit '<vault-item>'\n"
            "then re-run the rotation reading from VW (omit ROTATOR_NO_VW)."
        )
    return value


def _try_vw_fetch(provider: Provider) -> str | None:
    """Read value from Vaultwarden via rbw if admin_key_ref starts with vw://.

    Returns the value string on success, None on any failure (missing rbw,
    item not in vault, ambiguous lookup, etc.). Caller falls back to pin
    prompt when None.

    Honors $ROTATOR_NO_VW=1 to force pin prompt (testing / explicit re-paste).
    """
    if os.environ.get("ROTATOR_NO_VW") == "1":
        return None
    ref = provider.admin_key_ref or ""
    if not ref.startswith("vw://"):
        return None
    item = ref[len("vw://"):]
    if shutil.which("rbw") is None:
        return None
    out = subprocess.run(
        ["rbw", "get", item],
        capture_output=True,
        text=True,
        check=False,
    )
    if out.returncode != 0:
        return None
    val = out.stdout.strip()
    return val or None


def _derive_key_id(kind: str, value: str) -> str:
    """Non-secret label for state tracking. Never the full value."""
    if kind == "saas-telegram":
        # BotFather tokens look like `<bot_id>:<random>`. Bot id is public.
        head, sep, _ = value.partition(":")
        if sep and head.isdigit():
            return f"tg-bot-{head}"
        return f"manual-{value[:6]}"
    return f"manual-{value[:6]}"


def _validate(value: str, provider: Provider) -> None:
    """Enforce length floor + format regex. Raise RuntimeError on miss.

    Floor comes from provider.min_length OR DEFAULT_MIN_LEN[kind] OR 16.
    Pattern is optional; when set, value must match (re.search).
    """
    floor = provider.min_length or DEFAULT_MIN_LEN.get(provider.kind, 16)
    if len(value) < floor:
        raise RuntimeError(
            f"manual value rejected: length {len(value)} < required {floor} "
            f"for kind={provider.kind}. Re-run rotation and paste the full secret."
        )
    if provider.value_pattern:
        if not re.search(provider.value_pattern, value):
            raise RuntimeError(
                f"manual value rejected: does not match pattern "
                f"{provider.value_pattern!r} for {provider.key_name!r}. "
                f"Re-run rotation and paste the correctly-formatted secret."
            )


def _verify_telegram_identity(value: str, provider: Provider) -> None:
    """For saas-telegram: call getMe and assert bot identity matches manifest.

    PAN-477 guardrail. Skips when expected_bot_id/expected_username unset
    (manifest opted out of identity binding — discouraged but legal for
    legacy entries during migration).

    Raises RuntimeError on:
      - http != 200
      - ok != true
      - bot_id mismatch (when expected_bot_id set)
      - username mismatch (when expected_username set)

    Honors $ROTATOR_NO_IDENTITY_PROBE=1 to skip (testing only — emits warning).
    """
    if os.environ.get("ROTATOR_NO_IDENTITY_PROBE") == "1":
        print("[manual_provider] WARNING: ROTATOR_NO_IDENTITY_PROBE=1 — skipping getMe identity check")
        return
    if provider.expected_bot_id is None and provider.expected_username is None:
        # No binding declared. Print a soft warning so operators see the risk.
        print(
            f"[manual_provider] WARNING: provider.expected_bot_id/expected_username not set "
            f"for {provider.key_name!r} — capture-time identity check skipped. "
            f"Add expected_bot_id to manifest to enforce PAN-477 guardrail."
        )
        return
    try:
        import urllib.error
        import urllib.request

        req = urllib.request.Request(
            f"https://api.telegram.org/bot{value}/getMe",
            headers={"User-Agent": "secret-rotator/manual-provider"},
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            if r.status != 200:
                raise RuntimeError(f"getMe returned http {r.status}")
            import json as _json
            data = _json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(
            f"getMe failed for {provider.key_name!r}: http {e.code}. "
            f"Token may be invalid or already revoked. Re-capture from BotFather."
        ) from e
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError(f"getMe network error: {e}") from e

    if not data.get("ok"):
        raise RuntimeError(f"getMe returned ok=false: {str(data)[:120]}")

    result = data.get("result") or {}
    actual_id = result.get("id")
    actual_username = result.get("username")

    if provider.expected_bot_id is not None and actual_id != provider.expected_bot_id:
        raise RuntimeError(
            f"PAN-477 identity mismatch for {provider.key_name!r}: "
            f"getMe returned bot id={actual_id} (username={actual_username!r}), "
            f"but manifest declares expected_bot_id={provider.expected_bot_id}. "
            f"This token belongs to a DIFFERENT bot — refusing to accept it. "
            f"Either: (a) re-capture the correct bot's token, "
            f"(b) fix manifest if the secret was misnamed, "
            f"(c) rotate the OTHER bot under its own manifest entry."
        )

    if provider.expected_username is not None and actual_username != provider.expected_username:
        raise RuntimeError(
            f"PAN-477 identity mismatch for {provider.key_name!r}: "
            f"getMe returned username={actual_username!r} (id={actual_id}), "
            f"but manifest declares expected_username={provider.expected_username!r}."
        )


class ManualProvider:
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        if not provider.key_name:
            raise RuntimeError(
                f"manual provider requires provider.key_name in manifest "
                f"(kind={provider.kind}). Without it, the pinentry dialog "
                f"cannot name the secret unambiguously and operators paste "
                f"the wrong value."
            )
        # Prefer VW fetch when admin_key_ref points at a vault item — operator
        # may have already captured the new value via `pin | vw-add` and
        # re-pasting through pin is friction. Falls back to pin if vault
        # lookup fails or ROTATOR_NO_VW=1 is set.
        vw_value = _try_vw_fetch(provider)
        if vw_value is not None:
            print(
                f"[manual_provider] using value from VW item "
                f"'{(provider.admin_key_ref or '')[len('vw://'):]}' "
                f"(set ROTATOR_NO_VW=1 to force pin prompt)"
            )
            value = vw_value
        else:
            platform = KIND_LABELS.get(provider.kind, provider.kind)
            title = f"rotator: {platform} → {provider.key_name}"
            upstream = provider.upstream_url or DEFAULT_UPSTREAM.get(provider.kind, "upstream SaaS dashboard")
            description = (
                f"Paste new {platform} value for '{provider.key_name}'. "
                f"Fetch from: {upstream}"
            )
            value = _pin_prompt(title, description)
        _validate(value, provider)
        if provider.kind == "saas-telegram":
            _verify_telegram_identity(value, provider)
        key_id = _derive_key_id(provider.kind, value)
        return value, key_id

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        # Manual revoke handled in upstream UI as part of rotation workflow.
        return None
