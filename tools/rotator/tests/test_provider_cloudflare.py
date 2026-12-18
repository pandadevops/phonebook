"""CloudflareProvider tests — all CF API calls mocked.

No live HTTP. Mocks `urllib.request.urlopen` via `unittest.mock`.
"""
from __future__ import annotations

import io
import json
from unittest import mock

import pytest

from secret_rotator.providers.cloudflare import CloudflareProvider, CF_API_BASE
from secret_rotator.schema import Provider


def _mock_response(payload: dict, status: int = 200):
    """Build a context-manager mock for urlopen() returning JSON payload."""
    cm = mock.MagicMock()
    cm.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    cm.__enter__.return_value.status = status
    cm.__exit__.return_value = False
    return cm


@pytest.fixture
def provider() -> CloudflareProvider:
    return CloudflareProvider()


@pytest.fixture
def cf_admin_env(monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_ADMIN_KEY", "fake-admin-key")
    yield


def test_create_new_value_returns_token_and_id(provider, cf_admin_env):
    p = Provider(kind="saas-cloudflare", key_name="canary")
    create_resp = {
        "success": True,
        "errors": [],
        "result": {
            "id": "abcdef123456",
            "value": "v1.0-supersecrettoken",
            "status": "active",
        },
    }
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(create_resp)) as urlopen:
        value, key_id = provider.create_new_value(p)
    assert value == "v1.0-supersecrettoken"
    assert key_id == "abcdef123456"
    # Verify request was POST to /user/tokens with bearer header
    req = urlopen.call_args.args[0]
    assert req.method == "POST"
    assert req.full_url == f"{CF_API_BASE}/user/tokens"
    assert req.headers["Authorization"] == "Bearer fake-admin-key"
    assert req.headers["Content-type"] == "application/json"


def test_create_new_value_failure_propagates(provider, cf_admin_env):
    p = Provider(kind="saas-cloudflare", key_name="canary")
    fail_resp = {"success": False, "errors": [{"code": 1000, "message": "auth failed"}]}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(fail_resp)):
        with pytest.raises(RuntimeError, match="CF create token failed"):
            provider.create_new_value(p)


def test_admin_key_via_env_ref(provider, monkeypatch):
    monkeypatch.delenv("CLOUDFLARE_ADMIN_KEY", raising=False)
    monkeypatch.setenv("MY_CF_KEY", "ref-resolved-key")
    p = Provider(kind="saas-cloudflare", key_name="x", admin_key_ref="env://MY_CF_KEY")
    resp = {"success": True, "result": {"id": "x", "value": "y"}}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        provider.create_new_value(p)
    req = urlopen.call_args.args[0]
    assert req.headers["Authorization"] == "Bearer ref-resolved-key"


def test_admin_key_unresolved_raises(provider, monkeypatch):
    monkeypatch.delenv("CLOUDFLARE_ADMIN_KEY", raising=False)
    p = Provider(kind="saas-cloudflare", key_name="x")
    with pytest.raises(RuntimeError, match="admin key unresolved"):
        provider.create_new_value(p)


def test_admin_key_env_ref_missing_raises(provider, monkeypatch):
    monkeypatch.delenv("MISSING_VAR", raising=False)
    p = Provider(kind="saas-cloudflare", key_name="x", admin_key_ref="env://MISSING_VAR")
    with pytest.raises(RuntimeError, match="MISSING_VAR"):
        provider.create_new_value(p)


def test_revoke_old_calls_delete(provider, cf_admin_env):
    p = Provider(kind="saas-cloudflare", key_name="x")
    resp = {"success": True, "result": {}}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        provider.revoke_old(p, "abc123")
    req = urlopen.call_args.args[0]
    assert req.method == "DELETE"
    assert req.full_url == f"{CF_API_BASE}/user/tokens/abc123"


def test_revoke_old_404_is_idempotent(provider, cf_admin_env):
    import urllib.error
    p = Provider(kind="saas-cloudflare", key_name="x")
    err = urllib.error.HTTPError(
        url="https://api.cloudflare.com/client/v4/user/tokens/abc123",
        code=404,
        msg="Not Found",
        hdrs={},
        fp=io.BytesIO(b'{"success":false,"errors":[{"code":7003,"message":"not found"}]}'),
    )
    with mock.patch("urllib.request.urlopen", side_effect=err):
        # Should NOT raise — 404 = already-gone is treated as ok.
        provider.revoke_old(p, "abc123")


def test_revoke_old_with_no_key_id_skips(provider, cf_admin_env):
    p = Provider(kind="saas-cloudflare", key_name="x")
    with mock.patch("urllib.request.urlopen") as urlopen:
        provider.revoke_old(p, None)
    urlopen.assert_not_called()


def test_default_policy_used_when_no_template(provider, cf_admin_env):
    p = Provider(kind="saas-cloudflare", key_name="x")
    resp = {"success": True, "result": {"id": "i", "value": "v"}}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        provider.create_new_value(p)
    body = json.loads(urlopen.call_args.args[0].data.decode())
    assert "policies" in body and len(body["policies"]) == 1
    assert body["policies"][0]["effect"] == "allow"


def test_policy_template_loaded_from_file(provider, cf_admin_env, tmp_path):
    pol = [{"effect": "allow", "resources": {"*": "*"}, "permission_groups": []}]
    pf = tmp_path / "pol.json"
    pf.write_text(json.dumps(pol))
    p = Provider(kind="saas-cloudflare", key_name="x", policy_template="pol.json")
    resp = {"success": True, "result": {"id": "i", "value": "v"}}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        provider.create_new_value(p, repo_root=tmp_path)
    body = json.loads(urlopen.call_args.args[0].data.decode())
    assert body["policies"] == pol


def test_policy_template_missing_raises(provider, cf_admin_env):
    p = Provider(kind="saas-cloudflare", key_name="x", policy_template="nope.json")
    with pytest.raises(FileNotFoundError):
        provider.create_new_value(p)


def test_account_token_create_uses_account_endpoint(provider, cf_admin_env):
    p = Provider(kind="saas-cloudflare", key_name="pages", cf_account_id="a" * 32)
    resp = {"success": True, "result": {"id": "token-id", "value": "cfat_new"}}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        value, key_id = provider.create_new_value(p)
    assert value == "cfat_new"
    assert key_id == "token-id"
    req = urlopen.call_args.args[0]
    assert req.full_url == f"{CF_API_BASE}/accounts/{'a' * 32}/tokens"


def test_account_token_identity_probe(provider):
    p = Provider(kind="saas-cloudflare", key_name="pages", cf_account_id="a" * 32)
    resp = {"success": True, "result": {"id": "token-id", "status": "active"}}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        assert provider.identity_probe(p, "cfat_current") == "token-id"
    req = urlopen.call_args.args[0]
    assert req.full_url.endswith("/accounts/" + "a" * 32 + "/tokens/verify")


def test_account_token_revoke_uses_account_endpoint(provider, cf_admin_env):
    p = Provider(kind="saas-cloudflare", key_name="pages", cf_account_id="a" * 32)
    with mock.patch("urllib.request.urlopen", return_value=_mock_response({"success": True})) as urlopen:
        provider.revoke_old(p, "token-id")
    req = urlopen.call_args.args[0]
    assert req.full_url == f"{CF_API_BASE}/accounts/{'a' * 32}/tokens/token-id"


def test_user_admin_token_falls_back_to_user_endpoint_on_account_403(provider, cf_admin_env):
    import urllib.error

    p = Provider(kind="saas-cloudflare", key_name="canary", cf_account_id="a" * 32)
    err_403 = urllib.error.HTTPError(
        url=f"{CF_API_BASE}/accounts/{'a' * 32}/tokens",
        code=403,
        msg="Forbidden",
        hdrs={},
        fp=io.BytesIO(b'{"success":false,"errors":[{"code":9109,"message":"Unauthorized"}]}'),
    )
    ok_resp = _mock_response({"success": True, "result": {"id": "usr-id", "value": "usr-val"}})
    with mock.patch("urllib.request.urlopen", side_effect=[err_403, ok_resp]) as urlopen:
        val, kid = provider.create_new_value(p)
    assert (val, kid) == ("usr-val", "usr-id")
    assert urlopen.call_count == 2
    assert urlopen.call_args_list[0].args[0].full_url == f"{CF_API_BASE}/accounts/{'a' * 32}/tokens"
    assert urlopen.call_args_list[1].args[0].full_url == f"{CF_API_BASE}/user/tokens"


def test_cfat_admin_token_does_not_fallback_on_account_403(provider, monkeypatch):
    import urllib.error

    monkeypatch.setenv("CLOUDFLARE_ADMIN_KEY", "cfat_account_admin_key")
    p = Provider(kind="saas-cloudflare", key_name="canary", cf_account_id="a" * 32)
    err_403 = urllib.error.HTTPError(
        url=f"{CF_API_BASE}/accounts/{'a' * 32}/tokens",
        code=403,
        msg="Forbidden",
        hdrs={},
        fp=io.BytesIO(b'{"success":false,"errors":[{"code":9109,"message":"Unauthorized"}]}'),
    )
    with mock.patch("urllib.request.urlopen", side_effect=err_403) as urlopen:
        with pytest.raises(RuntimeError, match="403"):
            provider.create_new_value(p)
    assert urlopen.call_count == 1


def test_user_admin_token_revoke_falls_back_to_user_endpoint_on_account_403(provider, cf_admin_env):
    import urllib.error

    p = Provider(kind="saas-cloudflare", key_name="canary", cf_account_id="a" * 32)
    err_403 = urllib.error.HTTPError(
        url=f"{CF_API_BASE}/accounts/{'a' * 32}/tokens/old-id",
        code=403,
        msg="Forbidden",
        hdrs={},
        fp=io.BytesIO(b'{"success":false,"errors":[{"code":9109,"message":"Unauthorized"}]}'),
    )
    ok_resp = _mock_response({"success": True})
    with mock.patch("urllib.request.urlopen", side_effect=[err_403, ok_resp]) as urlopen:
        provider.revoke_old(p, "old-id")
    assert urlopen.call_count == 2
    assert urlopen.call_args_list[1].args[0].full_url == f"{CF_API_BASE}/user/tokens/old-id"


def test_user_token_identity_probe_without_account_id(provider):
    p = Provider(kind="saas-cloudflare", key_name="canary")
    resp = {"success": True, "result": {"id": "user-tok-id", "status": "active"}}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        assert provider.identity_probe(p, "user-token-val") == "user-tok-id"
    assert urlopen.call_args.args[0].full_url == f"{CF_API_BASE}/user/tokens/verify"
