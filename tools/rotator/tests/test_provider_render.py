"""Render Admin PAT provider tests (saas-render-admin)."""
from __future__ import annotations

import json
import urllib.error
from unittest.mock import patch

import pytest

from secret_rotator.providers.render import RenderAdminProvider
from secret_rotator.schema import Provider


class _Resp:
    def __init__(self, body, status=200):
        self._raw = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
        self.status = status

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False


@pytest.fixture(autouse=True)
def _admin_env(monkeypatch):
    monkeypatch.setenv("RENDER_ADMIN_KEY", "rnd_fake-admin")
    yield


def _provider(**kw):
    base = dict(
        kind="saas-render-admin",
        admin_key_ref="env://RENDER_ADMIN_KEY",
        key_name="test-render",
        render_owner_id="owner-uuid-123",
    )
    base.update(kw)
    return Provider(**base)


def test_create_returns_value_and_id():
    resp = {"id": "apikey-xyz", "key": "rnd_newvalue"}
    with patch("urllib.request.urlopen", return_value=_Resp(resp)) as m:
        v, kid = RenderAdminProvider().create_new_value(_provider())
    assert v == "rnd_newvalue"
    assert kid == "apikey-xyz"
    req = m.call_args[0][0]
    assert "/v1/owners/owner-uuid-123/api-keys" in req.full_url
    assert req.method == "POST"


def test_create_requires_owner_id():
    p = Provider(kind="saas-render-admin", admin_key_ref="env://RENDER_ADMIN_KEY")
    with pytest.raises(RuntimeError, match="render_owner_id"):
        RenderAdminProvider().create_new_value(p)


def test_create_fails_when_response_missing_id():
    with patch("urllib.request.urlopen", return_value=_Resp({})):
        with pytest.raises(RuntimeError, match="missing id/key"):
            RenderAdminProvider().create_new_value(_provider())


def test_revoke_old_calls_delete():
    with patch("urllib.request.urlopen", return_value=_Resp(b"")) as m:
        RenderAdminProvider().revoke_old(_provider(), "apikey-xyz")
    req = m.call_args[0][0]
    assert req.method == "DELETE"
    assert "/v1/owners/owner-uuid-123/api-keys/apikey-xyz" in req.full_url


def test_revoke_old_idempotent_on_404():
    err = urllib.error.HTTPError("u", 404, "Not Found", hdrs=None, fp=None)
    err.read = lambda: b"{}"
    with patch("urllib.request.urlopen", side_effect=err):
        RenderAdminProvider().revoke_old(_provider(), "apikey-xyz")  # no raise


def test_revoke_old_skips_without_owner_or_id():
    p_no_owner = Provider(kind="saas-render-admin", admin_key_ref="env://RENDER_ADMIN_KEY")
    with patch("urllib.request.urlopen") as m:
        RenderAdminProvider().revoke_old(_provider(), None)
        RenderAdminProvider().revoke_old(p_no_owner, "x")
    m.assert_not_called()


def test_identity_probe_matches_partial():
    list_resp = [
        {"apiKey": {"id": "apikey-A", "partialKey": "rnd_abcd"}},
        {"apiKey": {"id": "apikey-B", "partialKey": "rnd_zzzz"}},
    ]
    with patch("urllib.request.urlopen", return_value=_Resp(list_resp)):
        out = RenderAdminProvider().identity_probe(_provider(), "rnd_abcdefgh")
    assert out == "apikey-A"


def test_identity_probe_returns_none_on_no_match():
    list_resp = [{"apiKey": {"id": "apikey-A", "partialKey": "rnd_zzzz"}}]
    with patch("urllib.request.urlopen", return_value=_Resp(list_resp)):
        assert RenderAdminProvider().identity_probe(_provider(), "rnd_abcdefgh") is None


def test_identity_probe_returns_none_on_empty_value():
    assert RenderAdminProvider().identity_probe(_provider(), "") is None


def test_get_provider_resolves():
    from secret_rotator.providers import get_provider
    assert isinstance(get_provider("saas-render-admin"), RenderAdminProvider)
