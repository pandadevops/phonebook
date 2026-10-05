"""OCI auth-token provider tests — all OCI/OCIR calls are mocked."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from secret_rotator.providers.oci import OciAuthTokenProvider
from secret_rotator.schema import Provider


@pytest.fixture
def config(monkeypatch) -> Provider:
    monkeypatch.setenv("TEST_OCIR_USERNAME", "namespace/user")
    monkeypatch.setenv("TEST_OCIR_CURRENT", "current-value")
    return Provider(
        kind="saas-oci",
        key_name="agent-response",
        admin_key_ref="env://TEST_OCIR_CURRENT",
        oci_username_ref="env://TEST_OCIR_USERNAME",
        oci_user_id="user-id",
        oci_registry="iad.ocir.io",
        oci_verify_image="iad.ocir.io/namespace/repo:main",
    )


def _completed(payload: dict) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=[], returncode=0, stdout=json.dumps(payload), stderr=""
    )


def test_create_mints_once_and_validates(config):
    provider = OciAuthTokenProvider()
    with patch.object(provider, "_list_tokens", return_value=[{"id": "old-id"}]), \
         patch.object(provider, "_validate_ocir") as validate, \
         patch("secret_rotator.providers.oci._profile_values", return_value={"user": "user-id"}), \
         patch(
             "secret_rotator.providers.oci._run",
             return_value=_completed({"data": {"id": "new-id", "token": "new-value"}}),
         ) as run:
        value, key_id = provider.create_new_value(config)

    assert (value, key_id) == ("new-value", "new-id")
    validate.assert_called_once_with(config, "new-value")
    create_calls = [c for c in run.call_args_list if "create" in c.args[0]]
    assert len(create_calls) == 1


def test_create_validation_failure_revokes_new_and_restores_one_token(config):
    provider = OciAuthTokenProvider()
    with patch.object(
        provider,
        "_list_tokens",
        side_effect=[[{"id": "old-id"}], [{"id": "old-id"}]],
    ), patch.object(
        provider, "_validate_ocir", side_effect=RuntimeError("invalid")
    ), patch.object(provider, "_delete") as delete, patch(
        "secret_rotator.providers.oci._profile_values", return_value={"user": "user-id"}
    ), patch(
        "secret_rotator.providers.oci._run",
        return_value=_completed({"data": {"id": "new-id", "token": "new-value"}}),
    ):
        with pytest.raises(RuntimeError, match="was revoked; old token remains active"):
            provider.create_new_value(config)

    delete.assert_called_once_with(config, "new-id")


def test_identity_probe_validates_current_and_requires_one_token(config):
    provider = OciAuthTokenProvider()
    with patch.object(provider, "_validate_ocir") as validate, patch.object(
        provider, "_list_tokens", return_value=[{"id": "old-id"}]
    ):
        key_id = provider.identity_probe(config, "current-value")
    assert key_id == "old-id"
    validate.assert_called_once_with(config, "current-value")


def test_recover_uses_durable_value_without_mint(config):
    provider = OciAuthTokenProvider()
    with patch.object(
        provider, "_list_tokens", return_value=[{"id": "old-id"}, {"id": "new-id"}]
    ), patch.object(provider, "_validate_ocir") as validate:
        value = provider.recover_new_value(config, "new-id")
    assert value == "current-value"
    validate.assert_called_once_with(config, "current-value")


def test_revoke_old_requires_exactly_one_remaining(config):
    provider = OciAuthTokenProvider()
    with patch.object(provider, "_delete") as delete, patch.object(
        provider, "_list_tokens", return_value=[{"id": "new-id"}]
    ):
        provider.revoke_old(config, "old-id")
    delete.assert_called_once_with(config, "old-id")


def test_delete_is_idempotent_when_oci_reports_not_found(config):
    provider = OciAuthTokenProvider()
    missing = subprocess.CompletedProcess(
        args=[],
        returncode=1,
        stdout="",
        stderr="ServiceError: NotAuthorizedOrNotFound status: 404",
    )
    with patch(
        "secret_rotator.providers.oci._profile_values", return_value={"user": "user-id"}
    ), patch("secret_rotator.providers.oci.subprocess.run", return_value=missing):
        provider._delete(config, "already-gone-id")


def test_ocir_validation_keeps_token_out_of_argv_and_env(config):
    provider = OciAuthTokenProvider()
    calls: list[tuple[list[str], dict]] = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        if argv[:3] == ["crane", "auth", "login"]:
            docker_config = Path(kwargs["env"]["DOCKER_CONFIG"])
            (docker_config / "config.json").write_text("{}")
        return _completed({})

    with patch("secret_rotator.providers.oci._run", side_effect=fake_run), \
            patch("secret_rotator.providers.oci.shutil.which",
                  return_value="/usr/local/bin/crane"):
        provider._validate_ocir(config, "stdin-only-value")

    assert len(calls) == 2
    login_argv, login_kwargs = calls[0]
    assert "--password-stdin" in login_argv
    assert "stdin-only-value" not in " ".join(login_argv)
    assert "stdin-only-value" not in " ".join(
        f"{k}={v}" for k, v in login_kwargs["env"].items()
    )
    assert login_kwargs["input_value"] == "stdin-only-value\n"
    assert calls[1][0][:2] == ["crane", "manifest"]
