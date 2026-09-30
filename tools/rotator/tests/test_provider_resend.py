"""Resend API-key provider tests (saas-resend)."""
from __future__ import annotations

import json
import urllib.error
from unittest.mock import patch

import pytest

from secret_rotator.providers.resend import ResendProvider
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
    monkeypatch.setenv("RESEND_ADMIN_KEY", "re_fake-admin")
    yield


def _provider(**kw):
    base = dict(
        kind="saas-resend",
        admin_key_ref="env://RESEND_ADMIN_KEY",
        key_name="speak-friend",
    )
    base.update(kw)
    return Provider(**base)


def test_create_returns_value_and_id():
    resp = {"id": "key-xyz", "token": "re_newvalue"}
    with patch("urllib.request.urlopen", return_value=_Resp(resp)) as m:
        v, kid = ResendProvider().create_new_value(_provider())
    assert v == "re_newvalue"
    assert kid == "key-xyz"
    req = m.call_args[0][0]
    assert req.full_url == "https://api.resend.com/api-keys"
    assert req.method == "POST"
    body = json.loads(req.data.decode())
    assert body["permission"] == "sending_access"
    assert body["name"].startswith("speak-friend-")
    assert "domain_id" not in body  # unset when resend_domain_id absent


def test_create_includes_domain_id_when_set():
    resp = {"id": "key-xyz", "token": "re_newvalue"}
    with patch("urllib.request.urlopen", return_value=_Resp(resp)) as m:
        ResendProvider().create_new_value(_provider(resend_domain_id="dom-123"))
    body = json.loads(m.call_args[0][0].data.decode())
    assert body["domain_id"] == "dom-123"


def test_create_fails_when_response_missing_id():
    with patch("urllib.request.urlopen", return_value=_Resp({"token": "re_x"})):
        with pytest.raises(RuntimeError, match="missing id/token"):
            ResendProvider().create_new_value(_provider())


def test_create_fails_when_response_missing_token():
    with patch("urllib.request.urlopen", return_value=_Resp({"id": "key-xyz"})):
        with pytest.raises(RuntimeError, match="missing id/token"):
            ResendProvider().create_new_value(_provider())


def test_admin_key_unresolved_raises(monkeypatch):
    monkeypatch.delenv("RESEND_ADMIN_KEY", raising=False)
    p = Provider(kind="saas-resend", key_name="speak-friend")
    with pytest.raises(RuntimeError, match="admin key unresolved"):
        ResendProvider().create_new_value(p)


def test_revoke_old_calls_delete():
    with patch("urllib.request.urlopen", return_value=_Resp(b"")) as m:
        ResendProvider().revoke_old(_provider(), "key-xyz")
    req = m.call_args[0][0]
    assert req.method == "DELETE"
    assert req.full_url == "https://api.resend.com/api-keys/key-xyz"


def test_revoke_old_idempotent_on_404():
    err = urllib.error.HTTPError("u", 404, "Not Found", hdrs=None, fp=None)
    err.read = lambda: b"{}"
    with patch("urllib.request.urlopen", side_effect=err):
        ResendProvider().revoke_old(_provider(), "key-xyz")  # no raise


def test_revoke_old_reraises_non_404():
    err = urllib.error.HTTPError("u", 500, "Server Error", hdrs=None, fp=None)
    err.read = lambda: b"{}"
    with patch("urllib.request.urlopen", side_effect=err):
        with pytest.raises(RuntimeError, match="500"):
            ResendProvider().revoke_old(_provider(), "key-xyz")


def test_revoke_old_skips_without_id():
    with patch("urllib.request.urlopen") as m:
        ResendProvider().revoke_old(_provider(), None)
    m.assert_not_called()


def test_identity_probe_always_none():
    assert ResendProvider().identity_probe(_provider(), "re_anything") is None
    assert ResendProvider().identity_probe(_provider(), "") is None


def test_get_provider_resolves():
    from secret_rotator.providers import get_provider
    assert isinstance(get_provider("saas-resend"), ResendProvider)
