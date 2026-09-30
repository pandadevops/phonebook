"""CloudflareTokenVerifier tests."""
from __future__ import annotations

import json
from unittest import mock

import pytest

from secret_rotator.schema import Verify
from secret_rotator.verifiers.cf import CloudflareTokenVerifier, CF_USER_VERIFY_URL


def _mock_response(payload, status: int = 200):
    cm = mock.MagicMock()
    cm.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    cm.__enter__.return_value.status = status
    cm.__exit__.return_value = False
    return cm


@pytest.fixture
def verifier() -> CloudflareTokenVerifier:
    return CloudflareTokenVerifier()


def test_active_token_returns_ok(verifier):
    resp = {"success": True, "result": {"id": "i", "status": "active"}}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        status, err = verifier.check(Verify(kind="cf-token-verify"), new_value="tok-123")
    assert status == "ok"
    assert err is None
    req = urlopen.call_args.args[0]
    assert req.full_url == CF_USER_VERIFY_URL
    assert req.headers["Authorization"] == "Bearer tok-123"


def test_active_account_token_uses_account_endpoint(verifier):
    resp = {"success": True, "result": {"id": "i", "status": "active"}}
    verify = Verify(kind="cf-token-verify", cf_account_id="a" * 32)
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        status, err = verifier.check(verify, new_value="cfat_" + "x" * 48)
    assert status == "ok"
    assert err is None
    req = urlopen.call_args.args[0]
    assert req.full_url.endswith("/accounts/" + "a" * 32 + "/tokens/verify")


def test_account_token_requires_account_id(verifier):
    status, err = verifier.check(Verify(kind="cf-token-verify"), new_value="cfat_" + "x" * 48)
    assert status == "fail"
    assert "cf_account_id" in err


def test_disabled_token_fails(verifier):
    resp = {"success": True, "result": {"id": "i", "status": "disabled"}}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)):
        status, err = verifier.check(Verify(kind="cf-token-verify"), new_value="tok")
    assert status == "fail"
    assert "disabled" in err


def test_missing_value_fails(verifier):
    status, err = verifier.check(Verify(kind="cf-token-verify"), new_value=None)
    assert status == "fail"
    assert "new_value" in err


def test_http_error_fails(verifier):
    import urllib.error
    import io
    err = urllib.error.HTTPError(
        url=CF_USER_VERIFY_URL, code=401, msg="Unauthorized", hdrs={}, fp=io.BytesIO(b"")
    )
    with mock.patch("urllib.request.urlopen", side_effect=err):
        status, msg = verifier.check(Verify(kind="cf-token-verify"), new_value="tok")
    assert status == "fail"
    assert "401" in msg
