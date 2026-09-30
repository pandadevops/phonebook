"""Anthropic Admin API provider tests (saas-anthropic-admin)."""
from __future__ import annotations

import json
import urllib.error
from unittest.mock import patch

import pytest

from secret_rotator.providers.anthropic import AnthropicAdminProvider
from secret_rotator.schema import Provider


class _Resp:
    def __init__(self, body, status=200):
        self._raw = json.dumps(body).encode() if isinstance(body, dict) else body
        self.status = status

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False


@pytest.fixture(autouse=True)
def _admin_env(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_ADMIN_KEY", "sk-ant-admin-fake")
    yield


def _provider(**kw):
    base = dict(
        kind="saas-anthropic-admin",
        admin_key_ref="env://ANTHROPIC_ADMIN_KEY",
        key_name="test-anthropic",
    )
    base.update(kw)
    return Provider(**base)


def test_create_returns_value_and_id():
    resp = {"id": "apikey_abc123", "key": "sk-ant-api03-newvalue", "name": "x"}
    with patch("urllib.request.urlopen", return_value=_Resp(resp)) as m:
        v, kid = AnthropicAdminProvider().create_new_value(_provider())
    assert v == "sk-ant-api03-newvalue"
    assert kid == "apikey_abc123"
    req = m.call_args[0][0]
    assert "/v1/organizations/api_keys" in req.full_url
    assert req.method == "POST"
    assert "x-api-key" in req.headers or "X-api-key" in req.headers
    assert req.headers.get("Anthropic-version") == "2023-06-01"


def test_create_fails_when_response_missing_id():
    resp = {"name": "x"}  # no id, no key
    with patch("urllib.request.urlopen", return_value=_Resp(resp)):
        with pytest.raises(RuntimeError, match="missing id/key"):
            AnthropicAdminProvider().create_new_value(_provider())


def test_revoke_old_uses_post_inactive():
    """Anthropic doesn't DELETE — uses POST {status:inactive}."""
    with patch("urllib.request.urlopen", return_value=_Resp({})) as m:
        AnthropicAdminProvider().revoke_old(_provider(), "apikey_abc")
    req = m.call_args[0][0]
    assert req.method == "POST"
    assert "/v1/organizations/api_keys/apikey_abc" in req.full_url
    assert json.loads(req.data) == {"status": "inactive"}


def test_revoke_old_idempotent_on_404():
    err = urllib.error.HTTPError("u", 404, "Not Found", hdrs=None, fp=None)
    err.read = lambda: b"{}"
    with patch("urllib.request.urlopen", side_effect=err):
        AnthropicAdminProvider().revoke_old(_provider(), "apikey_abc")  # no raise


def test_revoke_old_skips_when_no_id():
    with patch("urllib.request.urlopen") as m:
        AnthropicAdminProvider().revoke_old(_provider(), None)
    m.assert_not_called()


def test_identity_probe_returns_id_when_match():
    list_resp = {"data": [
        {"id": "apikey_X", "partial_key_hint": "sk-ant-api03"},
        {"id": "apikey_Y", "partial_key_hint": "sk-ant-other"},
    ]}
    with patch("urllib.request.urlopen", return_value=_Resp(list_resp)):
        out = AnthropicAdminProvider().identity_probe(_provider(), "sk-ant-api03-xxx")
    assert out == "apikey_X"


def test_identity_probe_returns_none_on_empty_value():
    assert AnthropicAdminProvider().identity_probe(_provider(), "") is None


def test_identity_probe_returns_none_on_api_failure():
    err = urllib.error.HTTPError("u", 401, "Unauthorized", hdrs=None, fp=None)
    err.read = lambda: b"{}"
    with patch("urllib.request.urlopen", side_effect=err):
        assert AnthropicAdminProvider().identity_probe(_provider(), "x") is None


def test_get_provider_resolves():
    from secret_rotator.providers import get_provider
    assert isinstance(get_provider("saas-anthropic-admin"), AnthropicAdminProvider)
