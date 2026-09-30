"""vault_kv consumer tests (PAN-1106)."""
from __future__ import annotations

from unittest.mock import patch, MagicMock
import urllib.error

import pytest

from secret_rotator.consumers.vault_kv import VaultKvConsumer, _resolve_token, _http
from secret_rotator.schema import Consumer


# ---------------------------------------------------------------------------
# Helper factories
# ---------------------------------------------------------------------------

def _consumer(**kwargs) -> Consumer:
    defaults = dict(
        kind="vault_kv",
        vault_addr="https://vault.example.com:8200",
        vault_path="pandaops/mykey",
        vault_field="value",
        vault_token_ref="env://VAULT_TOKEN",
    )
    defaults.update(kwargs)
    return Consumer(**defaults)


def _ok_readback(field: str, value: str) -> tuple[int, dict]:
    return 200, {"data": {"data": {field: value}}}


# ---------------------------------------------------------------------------
# Case 1: dry-run returns skipped without network I/O
# ---------------------------------------------------------------------------

def test_dry_run_no_network():
    c = _consumer(vault_token_ref="vw://my-vault-token")
    with patch("urllib.request.urlopen") as mock_urlopen:
        status, label = VaultKvConsumer().apply(c, "newsecret", dry_run=True)
    mock_urlopen.assert_not_called()
    assert status == "skipped"
    assert "vault-kv://secret/pandaops/mykey#value" in label
    assert "dry-run" in label


# ---------------------------------------------------------------------------
# Case 2: missing required field is rejected with "fail"
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("drop_field", [
    "vault_addr",
    "vault_path",
    "vault_field",
    "vault_token_ref",
])
def test_missing_required_field_rejected(drop_field):
    kwargs = dict(
        vault_addr="https://vault.example.com:8200",
        vault_path="pandaops/mykey",
        vault_field="value",
        vault_token_ref="env://VAULT_TOKEN",
    )
    kwargs[drop_field] = None
    c = Consumer(kind="vault_kv", **kwargs)
    status, msg = VaultKvConsumer().apply(c, "v")
    assert status == "fail"
    assert drop_field in msg


# ---------------------------------------------------------------------------
# Case 3: happy path — PATCH succeeds + readback matches
# ---------------------------------------------------------------------------

def test_ok_path_patch_succeeds(monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "s.testtoken")
    c = _consumer()

    patch_resp = (200, {"data": {"version": 2}})
    readback_resp = _ok_readback("value", "newsecret")

    with patch(
        "secret_rotator.consumers.vault_kv._http",
        side_effect=[patch_resp, readback_resp],
    ) as mock_http:
        status, label = VaultKvConsumer().apply(c, "newsecret")

    assert status == "ok"
    assert label == "vault-kv://secret/pandaops/mykey#value"
    # First call must be PATCH
    first_call = mock_http.call_args_list[0]
    assert first_call.args[0] == "PATCH"
    assert first_call.kwargs["body"] == {"data": {"value": "newsecret"}}


# ---------------------------------------------------------------------------
# Case 4: PATCH returns 405 → falls back to GET+PUT, succeeds
# ---------------------------------------------------------------------------

def test_patch_405_falls_back_to_put(monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "s.testtoken")
    c = _consumer()

    patch_405 = (405, {})
    get_existing = (200, {"data": {"data": {"value": "oldval", "other": "kept"}}})
    put_ok = (200, {"data": {"version": 3}})
    readback = _ok_readback("value", "newsecret")

    with patch(
        "secret_rotator.consumers.vault_kv._http",
        side_effect=[patch_405, get_existing, put_ok, readback],
    ) as mock_http:
        status, label = VaultKvConsumer().apply(c, "newsecret")

    assert status == "ok"
    # PUT body must include preserved sibling field
    put_call = mock_http.call_args_list[2]
    assert put_call.args[0] == "PUT"
    body = put_call.kwargs["body"]
    assert body["data"]["value"] == "newsecret"
    assert body["data"]["other"] == "kept"


# ---------------------------------------------------------------------------
# Case 5: HTTP error on write returns ("fail", …)
# ---------------------------------------------------------------------------

def test_http_error_on_write_returns_fail(monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "s.testtoken")
    c = _consumer()

    # PATCH raises a RuntimeError (non-404/405 HTTP error → RuntimeError in _http)
    with patch(
        "secret_rotator.consumers.vault_kv._http",
        side_effect=RuntimeError("Vault API PATCH https://vault.example.com:8200/v1/secret/data/pandaops/mykey → HTTP 403: permission denied"),
    ):
        status, msg = VaultKvConsumer().apply(c, "newsecret")

    assert status == "fail"
    assert "403" in msg or "permission denied" in msg


# ---------------------------------------------------------------------------
# Case 6: readback mismatch returns ("fail", …)
# ---------------------------------------------------------------------------

def test_readback_mismatch_returns_fail(monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "s.testtoken")
    c = _consumer()

    patch_ok = (200, {"data": {"version": 2}})
    # Readback returns a DIFFERENT value (e.g. write didn't persist)
    bad_readback = (200, {"data": {"data": {"value": "stale_value"}}})

    with patch(
        "secret_rotator.consumers.vault_kv._http",
        side_effect=[patch_ok, bad_readback],
    ):
        status, msg = VaultKvConsumer().apply(c, "newsecret")

    assert status == "fail"
    assert "mismatch" in msg
    assert "value" in msg


# ---------------------------------------------------------------------------
# Case 7: get_consumer("vault_kv") resolves the correct class
# ---------------------------------------------------------------------------

def test_get_consumer_resolves_vault_kv():
    from secret_rotator.consumers import get_consumer
    consumer = get_consumer("vault_kv")
    assert isinstance(consumer, VaultKvConsumer)


# ---------------------------------------------------------------------------
# Case 8: token resolution via vw:// calls rbw
# ---------------------------------------------------------------------------

def test_token_ref_vw_calls_rbw(monkeypatch):
    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    c = _consumer(vault_token_ref="vw://my-vault-root-token")

    patch_ok = (200, {"data": {"version": 1}})
    readback = _ok_readback("value", "newsecret")

    import subprocess
    rbw_result = subprocess.CompletedProcess(
        args=[], returncode=0, stdout="s.resolved-token\n", stderr=""
    )
    with patch("subprocess.run", return_value=rbw_result), \
         patch("secret_rotator.consumers.vault_kv._http", side_effect=[patch_ok, readback]):
        status, label = VaultKvConsumer().apply(c, "newsecret")

    assert status == "ok"


# ---------------------------------------------------------------------------
# Case 9: unresolvable token_ref returns ("fail", …)
# ---------------------------------------------------------------------------

def test_unresolvable_token_ref_returns_fail(monkeypatch):
    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    c = _consumer(vault_token_ref="env://VAULT_TOKEN")
    # VAULT_TOKEN is not set → RuntimeError in _resolve_token
    status, msg = VaultKvConsumer().apply(c, "newsecret")
    assert status == "fail"
    assert "VAULT_TOKEN" in msg


# ---------------------------------------------------------------------------
# Case 10: custom mount is honoured in URL construction
# ---------------------------------------------------------------------------

def test_custom_mount_in_url(monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "s.testtoken")
    c = _consumer(vault_mount="kvv2")

    patch_ok = (200, {"data": {"version": 1}})
    readback = _ok_readback("value", "newsecret")

    with patch(
        "secret_rotator.consumers.vault_kv._http",
        side_effect=[patch_ok, readback],
    ) as mock_http:
        status, label = VaultKvConsumer().apply(c, "newsecret")

    assert status == "ok"
    assert "vault-kv://kvv2/" in label
    first_call_url = mock_http.call_args_list[0].args[1]
    assert "/v1/kvv2/data/" in first_call_url
