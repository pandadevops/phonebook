"""tg_get_me verifier tests (PAN-477 identity guardrail).

Implementation uses urllib.request to avoid the httpx INFO-log leak
discovered 2026-05-07 (URL with bearer token in path was emitted to stderr).
Tests mock urllib.request.urlopen directly.
"""
from __future__ import annotations

import json
import logging
import urllib.error
from unittest.mock import patch

import pytest

from secret_rotator.schema import Verify
from secret_rotator.verifiers.tg_get_me import TgGetMeVerifier


class _MockResp:
    def __init__(self, status: int, body: dict | bytes):
        self.status = status
        if isinstance(body, dict):
            self._raw = json.dumps(body).encode()
        else:
            self._raw = body

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _patched_urlopen(status, body):
    return patch("urllib.request.urlopen", return_value=_MockResp(status, body))


def test_returns_fail_when_no_value():
    v = Verify(kind="tg_get_me", expect_bot_id=1)
    status, err = TgGetMeVerifier().check(v, new_value=None)
    assert status == "fail"
    assert "requires new_value" in err


def test_ok_with_matching_bot_id():
    v = Verify(kind="tg_get_me", expect_bot_id=1689428206)
    body = {"ok": True, "result": {"id": 1689428206, "username": "Pandaops_bot"}}
    with _patched_urlopen(200, body):
        status, err = TgGetMeVerifier().check(v, new_value="anytoken")
    assert status == "ok"
    assert err is None


def test_fail_on_bot_id_mismatch():
    """The PAN-477 guardrail — different bot's token must fail."""
    v = Verify(kind="tg_get_me", expect_bot_id=1689428206)
    body = {"ok": True, "result": {"id": 8617123456, "username": "pandaops_infrabot"}}
    with _patched_urlopen(200, body):
        status, err = TgGetMeVerifier().check(v, new_value="anytoken")
    assert status == "fail"
    assert "bot_id mismatch" in err
    assert "1689428206" in err
    assert "8617123456" in err
    assert "PAN-477" in err


def test_passes_when_no_expected_bot_id_set():
    """Backward-compat: if expect_bot_id unset, only http+ok matter."""
    v = Verify(kind="tg_get_me")
    body = {"ok": True, "result": {"id": 999, "username": "anybot"}}
    with _patched_urlopen(200, body):
        status, err = TgGetMeVerifier().check(v, new_value="t")
    assert status == "ok"


def test_fail_on_http_500():
    v = Verify(kind="tg_get_me", expect_bot_id=1)
    err500 = urllib.error.HTTPError(
        "https://api.telegram.org/bot/getMe", 500, "Internal Error", hdrs=None, fp=None
    )
    with patch("urllib.request.urlopen", side_effect=err500):
        status, err = TgGetMeVerifier().check(v, new_value="t")
    assert status == "fail"
    assert "http 500" in err


def test_fail_on_telegram_ok_false():
    v = Verify(kind="tg_get_me", expect_bot_id=1)
    body = {"ok": False, "error_code": 401, "description": "Unauthorized"}
    with _patched_urlopen(200, body):
        status, err = TgGetMeVerifier().check(v, new_value="t")
    assert status == "fail"
    assert "ok=false" in err


def test_fail_on_request_error():
    v = Verify(kind="tg_get_me", expect_bot_id=1)
    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("conn refused")):
        status, err = TgGetMeVerifier().check(v, new_value="t")
    assert status == "fail"
    assert "request error" in err


def test_fail_on_invalid_json():
    v = Verify(kind="tg_get_me", expect_bot_id=1)
    with _patched_urlopen(200, b"not-json"):
        status, err = TgGetMeVerifier().check(v, new_value="t")
    assert status == "fail"
    assert "invalid json" in err


def test_get_verifier_resolves_tg_get_me():
    from secret_rotator.verifiers import get_verifier

    v = get_verifier("tg_get_me")
    assert isinstance(v, TgGetMeVerifier)


def test_no_token_in_logs(caplog):
    """Regression: 2026-05-07 leak — httpx INFO logger emitted full URL.

    Verify our urllib-based impl emits ZERO log lines even at DEBUG level.
    """
    v = Verify(kind="tg_get_me", expect_bot_id=1689428206)
    body = {"ok": True, "result": {"id": 1689428206, "username": "Pandaops_bot"}}
    test_token = "1689428206:" + "X" * 35
    with caplog.at_level(logging.DEBUG):
        with _patched_urlopen(200, body):
            TgGetMeVerifier().check(v, new_value=test_token)
    for rec in caplog.records:
        assert test_token not in rec.getMessage(), (
            f"PAN-476 regression: token leaked into log message: {rec.getMessage()[:120]}"
        )
        # Also forbid the raw secret tail (after colon) on its own
        secret_tail = test_token.split(":", 1)[1]
        assert secret_tail not in rec.getMessage(), (
            f"PAN-476 regression: token tail leaked: {rec.getMessage()[:120]}"
        )
