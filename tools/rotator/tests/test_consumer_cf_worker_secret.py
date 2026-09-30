"""cf_worker_secret consumer tests (PAN-1016). CF API + token resolution fully mocked.

Gap this consumer closes: wa-forward-secret rotations propagated to VM2 + vault
but left the CF Worker `panda-cron-triggers` copy stale (2026-05-30 rotation →
hourly 403s until manual sync 2026-06-09, PAN-1015).
"""
from __future__ import annotations

from unittest.mock import call, patch

import pytest

from secret_rotator.consumers.cf_worker_secret import (
    CF_API_BASE,
    CfWorkerSecretConsumer,
)
from secret_rotator.schema import Consumer, Location


def _consumer(**over):
    base = dict(
        kind="cf_worker_secret",
        script_name="panda-cron-triggers",
        binding="WA_FORWARD_SECRET",
        token_ref="vw://cf-workers-cron-triggers",
    )
    base.update(over)
    return Consumer(**base)


def _accounts_ok():
    return {"success": True, "result": [{"id": "acct-1", "name": "Panda DevOps"}]}


def _scripts_ok():
    return {"success": True, "result": [{"id": "panda-cron-triggers"}, {"id": "other-worker"}]}


def _put_ok():
    return {"success": True, "result": {"bindings": []}}


def test_apply_success_puts_secret():
    c = _consumer()
    with patch(
        "secret_rotator.consumers.cf_worker_secret._resolve_token", return_value="cf-tok"
    ), patch(
        "secret_rotator.consumers.cf_worker_secret._http_json",
        side_effect=[_accounts_ok(), _scripts_ok(), _put_ok()],
    ) as http:
        status, target = CfWorkerSecretConsumer().apply(c, "new-secret-value")
    assert status == "ok"
    assert "panda-cron-triggers" in target
    assert "WA_FORWARD_SECRET" in target
    # 3 calls: accounts, scripts list, PUT secret.
    assert http.call_count == 3
    put_call = http.call_args_list[2]
    method, url = put_call.args[0], put_call.args[1]
    assert method == "PUT"
    assert url == f"{CF_API_BASE}/accounts/acct-1/workers/scripts/panda-cron-triggers/secrets"
    body = put_call.args[3] if len(put_call.args) > 3 else put_call.kwargs["body"]
    assert body == {"name": "WA_FORWARD_SECRET", "text": "new-secret-value", "type": "secret_text"}


def test_secret_value_never_in_label():
    c = _consumer()
    with patch(
        "secret_rotator.consumers.cf_worker_secret._resolve_token", return_value="cf-tok"
    ), patch(
        "secret_rotator.consumers.cf_worker_secret._http_json",
        side_effect=[_accounts_ok(), _scripts_ok(), _put_ok()],
    ):
        status, target = CfWorkerSecretConsumer().apply(c, "super-secret-val")
    assert "super-secret-val" not in target


def test_dry_run_does_not_touch_api():
    c = _consumer()
    with patch("secret_rotator.consumers.cf_worker_secret._http_json") as http, patch(
        "secret_rotator.consumers.cf_worker_secret._resolve_token"
    ) as tok:
        status, target = CfWorkerSecretConsumer().apply(c, "x", dry_run=True)
    assert status == "skipped"
    http.assert_not_called()
    tok.assert_not_called()


def test_missing_fields_fail():
    c = _consumer(binding=None)
    status, err = CfWorkerSecretConsumer().apply(c, "x")
    assert status == "fail"
    assert "requires" in err


def test_token_unresolved_fails():
    c = _consumer()
    with patch(
        "secret_rotator.consumers.cf_worker_secret._resolve_token",
        side_effect=RuntimeError("rbw get failed"),
    ):
        status, err = CfWorkerSecretConsumer().apply(c, "x")
    assert status == "fail"
    assert "token" in err.lower()


def test_multiple_accounts_fail_no_put():
    """Exactly-1 visible account asserted before any mutation (PAN-1015 pattern)."""
    c = _consumer()
    two = {"success": True, "result": [{"id": "a1"}, {"id": "a2"}]}
    with patch(
        "secret_rotator.consumers.cf_worker_secret._resolve_token", return_value="cf-tok"
    ), patch(
        "secret_rotator.consumers.cf_worker_secret._http_json", side_effect=[two]
    ) as http:
        status, err = CfWorkerSecretConsumer().apply(c, "x")
    assert status == "fail"
    assert "account" in err.lower()
    assert http.call_count == 1  # stopped after accounts list


def test_zero_accounts_fail():
    c = _consumer()
    none = {"success": True, "result": []}
    with patch(
        "secret_rotator.consumers.cf_worker_secret._resolve_token", return_value="cf-tok"
    ), patch("secret_rotator.consumers.cf_worker_secret._http_json", side_effect=[none]):
        status, err = CfWorkerSecretConsumer().apply(c, "x")
    assert status == "fail"
    assert "account" in err.lower()


def test_script_absent_fails_no_put():
    """Script existence asserted before PUT — a typo'd script_name must not
    silently create a new worker secret namespace."""
    c = _consumer(script_name="no-such-worker")
    with patch(
        "secret_rotator.consumers.cf_worker_secret._resolve_token", return_value="cf-tok"
    ), patch(
        "secret_rotator.consumers.cf_worker_secret._http_json",
        side_effect=[_accounts_ok(), _scripts_ok()],
    ) as http:
        status, err = CfWorkerSecretConsumer().apply(c, "x")
    assert status == "fail"
    assert "no-such-worker" in err
    assert http.call_count == 2  # accounts + scripts list, no PUT


def test_api_success_false_fails():
    c = _consumer()
    put_fail = {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}
    with patch(
        "secret_rotator.consumers.cf_worker_secret._resolve_token", return_value="cf-tok"
    ), patch(
        "secret_rotator.consumers.cf_worker_secret._http_json",
        side_effect=[_accounts_ok(), _scripts_ok(), put_fail],
    ):
        status, err = CfWorkerSecretConsumer().apply(c, "x")
    assert status == "fail"
    assert "success" in err.lower() or "error" in err.lower()


def test_bare_token_ref_treated_as_vault_item():
    """Ticket spec uses bare phonebook key (`cf-workers-cron-triggers`) —
    resolved as a vault item, same as vw:// prefix."""
    from secret_rotator.consumers.cf_worker_secret import _resolve_token

    with patch(
        "secret_rotator.consumers.cf_worker_secret._rbw_get", return_value="tok"
    ) as rbw:
        assert _resolve_token("cf-workers-cron-triggers") == "tok"
        assert _resolve_token("vw://cf-workers-cron-triggers") == "tok"
    rbw.assert_has_calls([call("cf-workers-cron-triggers"), call("cf-workers-cron-triggers")])


def test_env_token_ref(monkeypatch):
    from secret_rotator.consumers.cf_worker_secret import _resolve_token

    monkeypatch.setenv("CF_WORKERS_TOKEN_TEST", "env-tok")
    assert _resolve_token("env://CF_WORKERS_TOKEN_TEST") == "env-tok"


# --- schema wiring -----------------------------------------------------------


def test_dispatcher_returns_consumer():
    from secret_rotator.consumers import get_consumer

    assert isinstance(get_consumer("cf_worker_secret"), CfWorkerSecretConsumer)


def test_location_cloudflare_cf_worker_secret_valid():
    loc = Location(
        host="cloudflare",
        format="cf_worker_secret",
        role="consumer",
        script="panda-cron-triggers",
        binding="WA_FORWARD_SECRET",
    )
    assert loc.script == "panda-cron-triggers"


def test_location_cf_worker_secret_requires_script_and_binding():
    with pytest.raises(ValueError, match="script"):
        Location(host="cloudflare", format="cf_worker_secret", role="consumer")


def test_location_script_only_valid_on_cf_worker_secret():
    with pytest.raises(ValueError, match="script"):
        Location(
            host="mac",
            format="rbw",
            role="source_of_truth",
            vault_item="x",
            script="panda-cron-triggers",
        )
