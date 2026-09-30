"""tg_get_me verifier — Telegram getMe with identity binding.

Calls https://api.telegram.org/bot<TOKEN>/getMe with the just-rotated
value. Asserts:
  1. http 200
  2. JSON .ok == true
  3. .result.id matches verify.expect_bot_id (when set)

The bot id check is the critical guard added after 2026-05-07 Pi5 mismap
incident (PAN-477) — without it, a rotation could write a *valid* token
that belongs to the *wrong* bot and verifier would still pass.

**Implementation note (2026-05-07 token-leak postmortem):**
We use urllib.request, NOT httpx, because httpx's INFO-level logger emits
"HTTP Request: GET <full-url> ..." which includes the bearer token (Telegram
puts the token in the URL path). urllib has no equivalent log statement.
Even if INFO logs are normally muted, pytest, debug shells, and curious
operators routinely raise levels — and the leak surface (token in URL) is
intrinsic to the Telegram Bot API, so we eliminate the source instead of
trying to gag every consumer of the log.

Example manifest block (tied to provider expected_bot_id):

    verify:
      kind: tg_get_me
      expect_bot_id: 1689428206
      timeout_sec: 5
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from secret_rotator.schema import Verify


class TgGetMeVerifier:
    def check(self, verify: Verify, new_value: str | None = None) -> tuple[str, str | None]:
        if new_value is None:
            return "fail", "tg_get_me requires new_value (rotated token)"
        url = f"https://api.telegram.org/bot{new_value}/getMe"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "secret-rotator/tg_get_me"},
        )
        try:
            with urllib.request.urlopen(req, timeout=verify.timeout_sec) as r:
                status = r.status
                raw = r.read()
        except urllib.error.HTTPError as e:
            return "fail", f"http {e.code}, expected 200"
        except (urllib.error.URLError, OSError) as e:
            return "fail", f"request error: {e}"
        if status != 200:
            return "fail", f"http {status}, expected 200"
        try:
            data = json.loads(raw)
        except ValueError as e:
            return "fail", f"invalid json: {e}"
        if not data.get("ok"):
            return "fail", f"telegram returned ok=false: {str(data)[:120]}"
        result = data.get("result") or {}
        bot_id = result.get("id")
        if verify.expect_bot_id is not None and bot_id != verify.expect_bot_id:
            return "fail", (
                f"bot_id mismatch: getMe returned id={bot_id} "
                f"(username={result.get('username')!r}), expected {verify.expect_bot_id}. "
                f"This is the PAN-477 guardrail — refusing identity drift."
            )
        return "ok", None
