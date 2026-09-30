"""CF Tunnel connector-token provider tests."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from secret_rotator.providers.cf_tunnel import CfTunnelTokenProvider
from secret_rotator.schema import Provider


class _Resp:
    def __init__(self, body, status=200):
        self._raw = json.dumps(body).encode()
        self.status = status

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False


@pytest.fixture(autouse=True)
def _admin_env(monkeypatch):
    monkeypatch.setenv("CLOUDFLARE_ADMIN_KEY", "fake-cf-admin")
    yield


def _provider(**kw):
    base = dict(
        kind="saas-cf-tunnel",
        admin_key_ref="env://CLOUDFLARE_ADMIN_KEY",
        cf_account_id="acct-123",
        cf_tunnel_id="tun-abc",
    )
    base.update(kw)
    return Provider(**base)


def test_create_rotates_then_fetches_token():
    # Locally-managed tunnel (remote_config falsy) -> rotate_credentials path.
    info_resp = {"success": True, "result": {"id": "tun-abc", "remote_config": False}}
    rotate_resp = {"success": True, "result": {"id": "tun-abc"}}
    token_resp = {"success": True, "result": "eyJrIjoiQUJDRCJ9"}
    p = _provider()
    with patch("urllib.request.urlopen", side_effect=[_Resp(info_resp), _Resp(rotate_resp), _Resp(token_resp)]) as m:
        v, kid = CfTunnelTokenProvider().create_new_value(p)
    assert v == "eyJrIjoiQUJDRCJ9"
    assert kid == "tun-abc"
    # Three calls: GET tunnel-info, rotate (POST), then token (GET).
    calls = m.call_args_list
    assert calls[0][0][0].method == "GET"
    assert calls[1][0][0].method == "POST"
    assert "rotate_credentials" in calls[1][0][0].full_url
    assert calls[2][0][0].method == "GET"
    assert calls[2][0][0].full_url.endswith("/token")


def test_create_remote_managed_patches_tunnel_secret():
    """Remotely-managed (token/dashboard) tunnels 404 on rotate_credentials and
    must rotate via PATCH tunnel_secret. remote_config=true selects that path."""
    info_resp = {"success": True, "result": {"id": "tun-abc", "remote_config": True}}
    patch_resp = {"success": True, "result": {"id": "tun-abc"}}
    token_resp = {"success": True, "result": "eyJuZXciOjF9"}
    p = _provider()
    with patch("urllib.request.urlopen", side_effect=[_Resp(info_resp), _Resp(patch_resp), _Resp(token_resp)]) as m:
        v, kid = CfTunnelTokenProvider().create_new_value(p)
    assert v == "eyJuZXciOjF9"
    assert kid == "tun-abc"
    calls = m.call_args_list
    # GET info, then PATCH (NOT rotate_credentials), then GET token.
    assert calls[0][0][0].method == "GET"
    assert calls[1][0][0].method == "PATCH"
    assert "rotate_credentials" not in calls[1][0][0].full_url
    assert calls[2][0][0].full_url.endswith("/token")


def test_create_requires_account_and_tunnel():
    with pytest.raises(RuntimeError, match="cf_account_id"):
        CfTunnelTokenProvider().create_new_value(
            Provider(kind="saas-cf-tunnel", admin_key_ref="env://CLOUDFLARE_ADMIN_KEY")
        )


def test_create_fails_when_rotate_unsuccessful():
    rotate_resp = {"success": False, "errors": [{"code": 1, "message": "nope"}]}
    p = _provider()
    with patch("urllib.request.urlopen", return_value=_Resp(rotate_resp)):
        with pytest.raises(RuntimeError, match="rotate_credentials failed"):
            CfTunnelTokenProvider().create_new_value(p)


def test_revoke_is_noop():
    p = _provider()
    with patch("urllib.request.urlopen") as m:
        CfTunnelTokenProvider().revoke_old(p, "tun-abc")
    m.assert_not_called()


def test_null_result_surfaces_scope_diagnostic():
    """Finding #5 (2026-06-15): admin_key_ref scoped to ONE tunnel returns
    success=true + result=null on siblings. Error message must point at the
    admin_key_ref + suggest broadening scope."""
    info_resp = {"success": True, "result": {"id": "tun-abc", "remote_config": False}}
    rotate_resp = {"success": True, "result": {"id": "tun-abc"}}
    # Sibling tunnel scope drift: success=true but result=null
    token_resp = {"success": True, "result": None}
    p = _provider()  # admin via env://CLOUDFLARE_ADMIN_KEY (fixture)
    with patch("urllib.request.urlopen", side_effect=[_Resp(info_resp), _Resp(rotate_resp), _Resp(token_resp)]):
        with pytest.raises(RuntimeError) as ei:
            CfTunnelTokenProvider().create_new_value(p)
    msg = str(ei.value)
    assert "null" in msg
    assert "env://CLOUDFLARE_ADMIN_KEY" in msg
    assert "scoped to a different tunnel" in msg or "account-wide" in msg


def test_rotate_failure_surfaces_admin_key_ref():
    """Rotate failure should name the admin_key_ref so operator knows which CF token to fix."""
    rotate_resp = {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}
    p = _provider()
    with patch("urllib.request.urlopen", return_value=_Resp(rotate_resp)):
        with pytest.raises(RuntimeError) as ei:
            CfTunnelTokenProvider().create_new_value(p)
    msg = str(ei.value)
    assert "env://CLOUDFLARE_ADMIN_KEY" in msg
    assert "tun-abc" in msg and "acct-123" in msg


def test_get_provider_resolves():
    from secret_rotator.providers import get_provider
    assert isinstance(get_provider("saas-cf-tunnel"), CfTunnelTokenProvider)
