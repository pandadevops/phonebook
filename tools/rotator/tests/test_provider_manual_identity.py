"""ManualProvider tg identity-binding tests (PAN-477)."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from secret_rotator.providers.manual_provider import ManualProvider, _verify_telegram_identity
from secret_rotator.schema import Provider


VALID_TG_TOKEN = "1689428206:" + "A" * 35  # mimics BotFather format, 46 chars total


class _MockResp:
    def __init__(self, status: int, body: dict):
        self.status = status
        self._body = body

    def read(self):
        return json.dumps(self._body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _patched_urlopen(status, body):
    return patch("urllib.request.urlopen", return_value=_MockResp(status, body))


def test_identity_skipped_when_no_expected():
    """Backward-compat: no expected_bot_id = warning + pass."""
    p = Provider(kind="saas-telegram", key_name="anybot")
    # no urlopen call expected
    _verify_telegram_identity(VALID_TG_TOKEN, p)


def test_identity_passes_on_match():
    p = Provider(kind="saas-telegram", key_name="pandaops_bot", expected_bot_id=1689428206)
    body = {"ok": True, "result": {"id": 1689428206, "username": "Pandaops_bot"}}
    with _patched_urlopen(200, body):
        _verify_telegram_identity(VALID_TG_TOKEN, p)


def test_identity_refuses_wrong_bot():
    """The PAN-477 case — Pi5 mismap would have been blocked here."""
    p = Provider(kind="saas-telegram", key_name="pandaops_bot", expected_bot_id=1689428206)
    body = {"ok": True, "result": {"id": 8617123456, "username": "pandaops_infrabot"}}
    with _patched_urlopen(200, body):
        with pytest.raises(RuntimeError, match="PAN-477 identity mismatch"):
            _verify_telegram_identity(VALID_TG_TOKEN, p)


def test_identity_refuses_wrong_username():
    p = Provider(kind="saas-telegram", key_name="x", expected_username="Pandaops_bot")
    body = {"ok": True, "result": {"id": 999, "username": "different_bot"}}
    with _patched_urlopen(200, body):
        with pytest.raises(RuntimeError, match="identity mismatch"):
            _verify_telegram_identity(VALID_TG_TOKEN, p)


def test_identity_refuses_on_telegram_error():
    p = Provider(kind="saas-telegram", key_name="x", expected_bot_id=1)
    body = {"ok": False, "error_code": 401, "description": "Unauthorized"}
    with _patched_urlopen(200, body):
        with pytest.raises(RuntimeError, match="ok=false"):
            _verify_telegram_identity(VALID_TG_TOKEN, p)


def test_env_skip_honored(monkeypatch):
    monkeypatch.setenv("ROTATOR_NO_IDENTITY_PROBE", "1")
    p = Provider(kind="saas-telegram", key_name="x", expected_bot_id=1)
    # no urlopen call — env skip short-circuits
    _verify_telegram_identity(VALID_TG_TOKEN, p)
