"""Portainer EE provider tests — mirrors test_provider_gitlab.py pattern.

Mocks urllib.request.urlopen for cloud calls + subprocess.run for rbw.
"""
from __future__ import annotations

import json
from unittest.mock import patch, MagicMock

import pytest

from secret_rotator.providers.portainer import PortainerProvider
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


def _provider(**kw):
    base = dict(
        kind="saas-portainer",
        admin_key_ref="env://PORTAINER_ADMIN_PWD",
        key_name="portainer-pi5-apikey",
        portainer_base_url="https://192.168.0.242:9000",
        portainer_username="d8vee",
        portainer_tls_verify=False,
    )
    base.update(kw)
    return Provider(**base)


@pytest.fixture(autouse=True)
def _admin_env(monkeypatch):
    monkeypatch.setenv("PORTAINER_ADMIN_PWD", "fake-admin-pwd")
    yield


def test_create_new_value_returns_raw_and_token_id():
    p = _provider()
    auth = {"jwt": "fake-jwt-12345"}
    me = {"Id": 1, "Username": "d8vee"}
    create = {"rawAPIKey": "ptr_NEWVALUE", "apiKey": {"id": 7, "description": "rotator-..."}}
    responses = [_Resp(auth), _Resp(me), _Resp(create)]
    with patch("urllib.request.urlopen", side_effect=responses) as m:
        v, kid = PortainerProvider().create_new_value(p)
    assert v == "ptr_NEWVALUE"
    assert kid == "7"
    # 3 calls: auth → /api/users/me → POST /api/users/1/tokens
    assert m.call_count == 3
    urls = [c.args[0].full_url for c in m.call_args_list]
    assert urls[0].endswith("/api/auth")
    assert urls[1].endswith("/api/users/me")
    assert urls[2].endswith("/api/users/1/tokens")
    # create body has description + password
    create_body = json.loads(m.call_args_list[2].args[0].data.decode())
    assert create_body["description"].startswith("rotator-portainer-pi5-apikey-")
    assert create_body["password"] == "fake-admin-pwd"


def test_create_handles_top_level_id_fallback():
    """Portainer EE older versions return id at top level, not under apiKey.id."""
    p = _provider()
    responses = [
        _Resp({"jwt": "j"}),
        _Resp({"Id": 1}),
        _Resp({"rawAPIKey": "ptr_X", "id": 42}),
    ]
    with patch("urllib.request.urlopen", side_effect=responses):
        v, kid = PortainerProvider().create_new_value(p)
    assert v == "ptr_X"
    assert kid == "42"


def test_create_raises_when_response_missing_rawapikey():
    p = _provider()
    responses = [
        _Resp({"jwt": "j"}),
        _Resp({"Id": 1}),
        _Resp({"id": 99}),  # no rawAPIKey
    ]
    with patch("urllib.request.urlopen", side_effect=responses):
        with pytest.raises(RuntimeError, match="missing rawAPIKey"):
            PortainerProvider().create_new_value(p)


def test_revoke_old_calls_delete_endpoint():
    p = _provider()
    responses = [_Resp({"jwt": "j"}), _Resp({"Id": 1}), _Resp(b"", status=204)]
    with patch("urllib.request.urlopen", side_effect=responses) as m:
        PortainerProvider().revoke_old(p, "7")
    assert m.call_count == 3
    delete_req = m.call_args_list[2].args[0]
    assert delete_req.method == "DELETE"
    assert delete_req.full_url.endswith("/api/users/1/tokens/7")


def test_revoke_old_noop_when_key_id_none():
    p = _provider()
    with patch("urllib.request.urlopen") as m:
        result = PortainerProvider().revoke_old(p, None)
    assert result is None
    m.assert_not_called()


def test_revoke_old_swallows_404():
    p = _provider()
    import urllib.error

    class _Err404(urllib.error.HTTPError):
        def __init__(self):
            self.code = 404
        def read(self):
            return b'{"err":"not found"}'

    def _raise_seq(*a, **kw):
        if not hasattr(_raise_seq, "n"):
            _raise_seq.n = 0
        _raise_seq.n += 1
        if _raise_seq.n == 1:
            return _Resp({"jwt": "j"})
        if _raise_seq.n == 2:
            return _Resp({"Id": 1})
        raise _Err404()

    with patch("urllib.request.urlopen", side_effect=_raise_seq):
        # Should not raise
        PortainerProvider().revoke_old(p, "999")


def test_missing_base_url_raises():
    p = Provider(
        kind="saas-portainer",
        admin_key_ref="env://PORTAINER_ADMIN_PWD",
        key_name="test",
        portainer_username="d8vee",
    )
    with pytest.raises(RuntimeError, match="portainer_base_url"):
        PortainerProvider().create_new_value(p)


def test_missing_username_raises_when_vault_lookup_fails():
    p = Provider(
        kind="saas-portainer",
        admin_key_ref="vw://portainer-pi5",
        key_name="test",
        portainer_base_url="https://192.168.0.242:9000",
    )
    # Mock rbw returns empty username + ok password
    def _fake_rbw(args, **kw):
        m = MagicMock()
        if "username" in args:
            m.returncode = 0
            m.stdout = ""  # no username on vault entry
            m.stderr = ""
        else:
            m.returncode = 0
            m.stdout = "fake-pwd"
            m.stderr = ""
        return m

    with patch("subprocess.run", side_effect=_fake_rbw):
        with pytest.raises(RuntimeError, match="username unresolved"):
            PortainerProvider().create_new_value(p)


def test_vault_admin_key_resolution_strips_whitespace():
    p = Provider(
        kind="saas-portainer",
        admin_key_ref="vw://portainer-pi5",
        key_name="test",
        portainer_base_url="https://192.168.0.242:9000",
    )

    def _fake_rbw(args, **kw):
        m = MagicMock()
        m.returncode = 0
        m.stderr = ""
        if "username" in args:
            m.stdout = "d8vee\n"
        else:
            m.stdout = "  vault-pwd-with-whitespace  \n"
        return m

    auth_called = {}

    def _capture(req, **kw):
        if "/api/auth" in req.full_url:
            auth_called["body"] = json.loads(req.data.decode())
            return _Resp({"jwt": "j"})
        if "/api/users/me" in req.full_url:
            return _Resp({"Id": 1})
        return _Resp({"rawAPIKey": "ptr_X", "id": 1})

    with patch("subprocess.run", side_effect=_fake_rbw):
        with patch("urllib.request.urlopen", side_effect=_capture):
            PortainerProvider().create_new_value(p)
    assert auth_called["body"]["username"] == "d8vee"
    # Whitespace stripped (rbw returns trailing newline; .strip() applied)
    assert auth_called["body"]["password"] == "vault-pwd-with-whitespace"
