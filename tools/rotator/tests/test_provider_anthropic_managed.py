"""AnthropicManagedProvider tests (PAN-498 #2 plan B)."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from secret_rotator.providers.anthropic import AnthropicManagedProvider
from secret_rotator.schema import Provider


def _provider(**overrides) -> Provider:
    base = dict(
        kind="saas-anthropic-managed",
        admin_key_ref="vw://operator-paste-here",
        revoke_admin_ref="vw://rotator-anthropic-admin-key",
        key_name="anthropic-api-key",
        min_length=20,
        value_pattern=r"^sk-ant-",
    )
    base.update(overrides)
    return Provider(**base)


def _stub_resolve_ref(ref, env_fallback):
    mapping = {
        "vw://operator-paste-here": "sk-ant-api03-newvalue-from-operator-capture",
        "vw://rotator-anthropic-admin-key": "sk-ant-admin01-fakeadmin",
    }
    if ref in mapping:
        return mapping[ref]
    raise RuntimeError(f"unmocked ref: {ref}")


def test_create_new_value_picks_newest_active_key_id():
    p = _provider()
    list_resp = {
        "data": [
            {"id": "apikey_old", "created_at": "2026-04-01T00:00:00Z", "status": "active"},
            {"id": "apikey_new", "created_at": "2026-05-07T12:00:00Z", "status": "active"},
        ]
    }
    with patch("secret_rotator.providers.anthropic._resolve_ref", side_effect=_stub_resolve_ref), \
         patch("secret_rotator.providers.anthropic._http", return_value=list_resp) as mock_http:
        value, key_id = AnthropicManagedProvider().create_new_value(p)
    assert value.startswith("sk-ant-api03-")
    assert key_id == "apikey_new"
    args, _ = mock_http.call_args
    assert args[0] == "GET"
    assert "/v1/organizations/api_keys" in args[1]


def test_create_new_value_rejects_pattern_mismatch():
    p = _provider()
    with patch("secret_rotator.providers.anthropic._resolve_ref", return_value="not-a-real-key"):
        with pytest.raises(RuntimeError, match="value_pattern"):
            AnthropicManagedProvider().create_new_value(p)


def test_create_new_value_rejects_short_value():
    p = _provider(min_length=999)
    with patch("secret_rotator.providers.anthropic._resolve_ref", side_effect=_stub_resolve_ref):
        with pytest.raises(RuntimeError, match="min_length"):
            AnthropicManagedProvider().create_new_value(p)


def test_create_new_value_raises_when_no_active_keys():
    p = _provider()
    with patch("secret_rotator.providers.anthropic._resolve_ref", side_effect=_stub_resolve_ref), \
         patch("secret_rotator.providers.anthropic._http", return_value={"data": []}):
        with pytest.raises(RuntimeError, match="no active keys"):
            AnthropicManagedProvider().create_new_value(p)


def test_revoke_old_skips_when_no_id():
    p = _provider()
    with patch("secret_rotator.providers.anthropic._http") as mock_http:
        AnthropicManagedProvider().revoke_old(p, None)
    mock_http.assert_not_called()


def test_revoke_old_skips_synthetic_id_from_legacy_manual():
    p = _provider()
    with patch("secret_rotator.providers.anthropic._http") as mock_http:
        AnthropicManagedProvider().revoke_old(p, "manual-sk-ant-api0-bba5ba")
    mock_http.assert_not_called()


def test_revoke_old_posts_inactive_for_real_apikey_id():
    p = _provider()
    with patch("secret_rotator.providers.anthropic._resolve_ref", side_effect=_stub_resolve_ref), \
         patch("secret_rotator.providers.anthropic._http", return_value={}) as mock_http:
        AnthropicManagedProvider().revoke_old(p, "apikey_oldone")
    mock_http.assert_called_once()
    args, _ = mock_http.call_args
    assert args[0] == "POST"
    assert args[1].endswith("/api_keys/apikey_oldone")
    # body is positional arg 3
    assert args[3] == {"status": "inactive"}


def test_revoke_old_swallows_404():
    p = _provider()
    with patch("secret_rotator.providers.anthropic._resolve_ref", side_effect=_stub_resolve_ref), \
         patch(
             "secret_rotator.providers.anthropic._http",
             side_effect=RuntimeError("Anthropic API POST … → 404: not found"),
         ):
        # Should NOT raise.
        AnthropicManagedProvider().revoke_old(p, "apikey_gone")


def test_probe_vault_is_new_value_flag_set():
    """Engine contract: vault value is operator-prestaged NEW value — no probe."""
    assert AnthropicManagedProvider.probe_vault_is_new_value is True


def test_resolve_old_key_id_picks_newest_active_excluding_new():
    """The true old key is the newest ACTIVE key other than the adopted one."""
    p = _provider()
    list_resp = {
        "data": [
            {"id": "apikey_new", "created_at": "2026-12-14T13:28:04Z", "status": "active"},
            {"id": "apikey_old", "created_at": "2026-09-15T21:58:13Z", "status": "active"},
            {"id": "apikey_ghost", "created_at": "2026-11-01T00:00:00Z", "status": "inactive"},
        ]
    }
    with patch("secret_rotator.providers.anthropic._resolve_ref", side_effect=_stub_resolve_ref), \
         patch("secret_rotator.providers.anthropic._http", return_value=list_resp) as mock_http:
        out = AnthropicManagedProvider().resolve_old_key_id(p, "apikey_new")
    assert out == "apikey_old"
    args, _ = mock_http.call_args
    assert "status=active" in args[1]


def test_resolve_old_key_id_none_when_only_new_is_active():
    p = _provider()
    list_resp = {"data": [{"id": "apikey_new", "created_at": "2026-12-14T13:28:04Z"}]}
    with patch("secret_rotator.providers.anthropic._resolve_ref", side_effect=_stub_resolve_ref), \
         patch("secret_rotator.providers.anthropic._http", return_value=list_resp):
        assert AnthropicManagedProvider().resolve_old_key_id(p, "apikey_new") is None


def test_resolve_old_key_id_none_without_exclude_match():
    """exclude_key_id=None (probe never ran) still yields the newest active key."""
    p = _provider()
    list_resp = {
        "data": [
            {"id": "apikey_a", "created_at": "2026-09-15T21:58:13Z"},
            {"id": "apikey_b", "created_at": "2026-05-01T00:00:00Z"},
        ]
    }
    with patch("secret_rotator.providers.anthropic._resolve_ref", side_effect=_stub_resolve_ref), \
         patch("secret_rotator.providers.anthropic._http", return_value=list_resp):
        assert AnthropicManagedProvider().resolve_old_key_id(p, None) == "apikey_a"


def test_resolve_old_key_id_none_on_api_failure():
    p = _provider()
    with patch("secret_rotator.providers.anthropic._resolve_ref", side_effect=_stub_resolve_ref), \
         patch("secret_rotator.providers.anthropic._http", side_effect=RuntimeError("boom")):
        assert AnthropicManagedProvider().resolve_old_key_id(p, "apikey_new") is None


def test_resolve_old_key_id_none_when_rbw_missing():
    """Linux CI has no rbw binary: OSError from _resolve_ref must fail safe (None)."""
    p = _provider()
    with patch(
        "secret_rotator.providers.anthropic._resolve_ref",
        side_effect=FileNotFoundError(2, "No such file or directory: 'rbw'"),
    ):
        assert AnthropicManagedProvider().resolve_old_key_id(p, "apikey_new") is None


def test_resolve_old_key_id_none_without_admin_ref():
    p = _provider(revoke_admin_ref=None)
    with patch("secret_rotator.providers.anthropic._http") as mock_http:
        assert AnthropicManagedProvider().resolve_old_key_id(p, "apikey_new") is None
    mock_http.assert_not_called()
