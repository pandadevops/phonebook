"""OCI IAM auth-token provider with OCIR validation.

Lifecycle:
1. Resolve the target OCI user without reading a raw session-token file.
2. Require exactly one existing auth token and capture its non-secret id.
3. Mint exactly one replacement with ``oci iam auth-token create``.
4. Validate the one-time value against OCIR with ``crane`` using a private
   temporary Docker config. The token is stdin only, never argv or env.
5. Let the engine distribute and verify every consumer.
6. Delete the old token and require exactly one active token afterward.

``admin_key_ref`` is the durable Vaultwarden entry containing the current
registry token. Its username field is used for OCIR login unless
``oci_username_ref`` is set explicitly. OCI API authentication comes from the
configured OCI CLI profile; raw API keys/session tokens are never loaded here.
"""
from __future__ import annotations

import configparser
import json
import os
import shutil
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from secret_rotator.schema import Provider


def _run(
    argv: list[str],
    *,
    input_value: str | None = None,
    env: dict[str, str] | None = None,
    operation: str,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        argv,
        input=input_value,
        text=True,
        capture_output=True,
        check=False,
        timeout=60,
        env=env,
    )
    if result.returncode != 0:
        # Do not include stdout/stderr: create/login failures can echo a
        # one-time credential depending on CLI version and debug settings.
        raise RuntimeError(f"{operation} failed (rc={result.returncode})")
    return result


def _config_path(provider: Provider) -> Path:
    raw = provider.oci_config_file or "~/.oci/config"
    return Path(os.path.expanduser(raw))


def _profile_values(provider: Provider) -> dict[str, str]:
    path = _config_path(provider)
    if not path.is_file():
        raise RuntimeError(f"OCI CLI config not found: {path}")
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(path)
    profile = provider.oci_profile or "DEFAULT"
    if profile == "DEFAULT":
        values = dict(parser.defaults())
    elif parser.has_section(profile):
        values = dict(parser[profile])
    else:
        raise RuntimeError(f"OCI CLI profile '{profile}' not found in {path}")
    return {str(k): str(v) for k, v in values.items()}


def _oci_auth_mode(provider: Provider, values: dict[str, str]) -> str | None:
    if provider.oci_auth == "security_token":
        return "security_token"
    if provider.oci_auth == "api_key":
        return None
    return "security_token" if values.get("security_token_file") else None


def _oci_argv(provider: Provider, *parts: str) -> list[str]:
    values = _profile_values(provider)
    argv = ["oci", *parts, "--profile", provider.oci_profile or "DEFAULT"]
    auth_mode = _oci_auth_mode(provider, values)
    if auth_mode:
        argv.extend(["--auth", auth_mode])
    if provider.oci_config_file:
        argv.extend(["--config-file", str(_config_path(provider))])
    argv.extend(["--output", "json"])
    return argv


def _json_result(result: subprocess.CompletedProcess[str], operation: str) -> dict:
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"{operation} returned invalid JSON") from exc
    if not isinstance(payload, dict):
        raise RuntimeError(f"{operation} returned a non-object response")
    return payload


def _resolve_vw_field(ref: str, field: str) -> str:
    if not ref.startswith("vw://"):
        raise RuntimeError(f"Expected vw:// reference for {field}")
    item = ref[len("vw://"):].split("#", 1)[0]
    cmd = ["rbw", "get"]
    if field != "password":
        cmd.extend(["--field", field])
    cmd.append(item)
    result = _run(cmd, operation=f"resolve Vaultwarden {field}")
    value = result.stdout.rstrip("\n")
    if not value:
        raise RuntimeError(f"Vaultwarden item '{item}' has no {field}")
    return value


def _resolve_ref(ref: str, *, default_vw_field: str) -> str:
    if ref.startswith("env://"):
        name = ref[len("env://"):]
        value = os.environ.get(name)
        if not value:
            raise RuntimeError(f"Environment variable '{name}' is unset")
        return value
    if ref.startswith("vw://"):
        explicit_field = ref.split("#", 1)[1] if "#" in ref else default_vw_field
        return _resolve_vw_field(ref, explicit_field)
    raise RuntimeError("Reference must use vw:// or env://")


class OciAuthTokenProvider:
    """Mint, validate, recover, roll back, and revoke OCI auth tokens."""

    def _registry_username(self, provider: Provider) -> str:
        ref = provider.oci_username_ref or provider.admin_key_ref or ""
        return _resolve_ref(ref, default_vw_field="username")

    def _current_value(self, provider: Provider) -> str:
        ref = provider.admin_key_ref or ""
        return _resolve_ref(ref, default_vw_field="password")

    def _user_id(self, provider: Provider) -> str:
        if provider.oci_user_id:
            return provider.oci_user_id
        values = _profile_values(provider)
        if values.get("user"):
            return values["user"]

        tenancy = values.get("tenancy")
        if not tenancy:
            raise RuntimeError(
                "OCI user id unresolved: set provider.oci_user_id or configure "
                "user/tenancy in the OCI CLI profile"
            )
        result = _run(
            _oci_argv(
                provider,
                "iam",
                "user",
                "list",
                "--compartment-id",
                tenancy,
                "--all",
            ),
            operation="OCI user discovery",
        )
        data = _json_result(result, "OCI user discovery").get("data") or []
        username = self._registry_username(provider)
        candidates = [
            row
            for row in data
            if isinstance(row, dict)
            and row.get("id")
            and row.get("name")
            and (username == row["name"] or username.endswith("/" + row["name"]))
            and row.get("lifecycle-state", "ACTIVE") == "ACTIVE"
        ]
        if len(candidates) != 1:
            raise RuntimeError(
                "OCI user discovery did not find exactly one active user matching "
                f"the OCIR username (matches={len(candidates)})"
            )
        return str(candidates[0]["id"])

    def _list_tokens(self, provider: Provider) -> list[dict]:
        result = _run(
            _oci_argv(
                provider,
                "iam",
                "auth-token",
                "list",
                "--user-id",
                self._user_id(provider),
                "--all",
            ),
            operation="OCI auth-token list",
        )
        data = _json_result(result, "OCI auth-token list").get("data") or []
        if not isinstance(data, list):
            raise RuntimeError("OCI auth-token list response has invalid data")
        return [row for row in data if isinstance(row, dict) and row.get("id")]

    def _delete(self, provider: Provider, key_id: str) -> None:
        result = subprocess.run(
            _oci_argv(
                provider,
                "iam",
                "auth-token",
                "delete",
                "--user-id",
                self._user_id(provider),
                "--auth-token-id",
                key_id,
                "--force",
            ),
            text=True,
            capture_output=True,
            check=False,
            timeout=60,
        )
        if result.returncode == 0:
            return
        # OCI intentionally conflates missing-resource and unauthorized errors.
        # Treat the former shape as idempotent; the mandatory list/count check
        # immediately afterward still catches a permission failure that left
        # the token active.
        error_text = (result.stderr or "").lower()
        if "notauthorizedornotfound" in error_text or "status: 404" in error_text:
            return
        raise RuntimeError(
            f"OCI auth-token delete failed (rc={result.returncode})"
        )

    def _validate_ocir(self, provider: Provider, value: str) -> None:
        registry = provider.oci_registry or ""
        image = provider.oci_verify_image or ""
        if not registry or not image:
            raise RuntimeError("saas-oci requires oci_registry + oci_verify_image")
        if not image.startswith(registry.rstrip("/") + "/"):
            raise RuntimeError("oci_verify_image must belong to oci_registry")
        if not shutil.which("crane"):
            raise RuntimeError("saas-oci OCIR validation requires crane on PATH")

        username = self._registry_username(provider)
        with tempfile.TemporaryDirectory(prefix="oci-rotator-crane-") as tmp:
            os.chmod(tmp, stat.S_IRWXU)
            env = os.environ.copy()
            env["DOCKER_CONFIG"] = tmp
            _run(
                [
                    "crane",
                    "auth",
                    "login",
                    "--username",
                    username,
                    "--password-stdin",
                    registry,
                ],
                input_value=value + "\n",
                env=env,
                operation="OCIR login validation",
            )
            config = Path(tmp) / "config.json"
            if not config.is_file():
                raise RuntimeError("crane login did not create a Docker config")
            os.chmod(config, stat.S_IRUSR | stat.S_IWUSR)
            _run(
                ["crane", "manifest", image],
                env=env,
                operation="OCIR manifest validation",
            )

    def identity_probe(self, provider: Provider, value: str) -> str | None:
        if not value:
            return None
        # Bind the current durable value to the configured OCIR identity before
        # minting, then require the documented one-old-token starting state.
        self._validate_ocir(provider, value)
        tokens = self._list_tokens(provider)
        if len(tokens) != 1:
            raise RuntimeError(
                "saas-oci preflight requires exactly one active auth token "
                f"before mint (found {len(tokens)})"
            )
        return str(tokens[0]["id"])

    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        tokens = self._list_tokens(provider)
        if len(tokens) != 1:
            raise RuntimeError(
                "saas-oci refuses to mint unless exactly one auth token is active "
                f"(found {len(tokens)})"
            )
        description = (
            f"rotator-{provider.key_name or 'ocir'}-"
            f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        )
        result = _run(
            _oci_argv(
                provider,
                "iam",
                "auth-token",
                "create",
                "--user-id",
                self._user_id(provider),
                "--description",
                description,
            ),
            operation="OCI auth-token create",
        )
        data = _json_result(result, "OCI auth-token create").get("data") or {}
        key_id = data.get("id") if isinstance(data, dict) else None
        value = data.get("token") if isinstance(data, dict) else None
        if not key_id or not value:
            raise RuntimeError("OCI auth-token create response missing id/token")
        try:
            self._validate_ocir(provider, str(value))
        except Exception as validation_error:
            try:
                self._delete(provider, str(key_id))
                remaining = self._list_tokens(provider)
                if len(remaining) != 1:
                    raise RuntimeError(
                        "validation rollback did not restore one-token state"
                    )
            except Exception as rollback_error:
                raise RuntimeError(
                    "new OCI token failed OCIR validation and automatic revoke also failed; "
                    f"manual cleanup required for key_id={key_id}"
                ) from rollback_error
            raise RuntimeError(
                "new OCI token failed OCIR validation and was revoked; old token remains active"
            ) from validation_error
        return str(value), str(key_id)

    def recover_new_value(self, provider: Provider, new_key_id: str) -> str:
        tokens = self._list_tokens(provider)
        ids = {str(row["id"]) for row in tokens}
        if new_key_id not in ids:
            raise RuntimeError(
                "cannot resume saas-oci rotation: recorded new key id is not active"
            )
        value = self._current_value(provider)
        self._validate_ocir(provider, value)
        return value

    def rollback_new(self, provider: Provider, new_key_id: str) -> None:
        self._delete(provider, new_key_id)
        remaining = self._list_tokens(provider)
        if len(remaining) != 1:
            raise RuntimeError(
                "OCI rollback expected exactly one remaining auth token "
                f"(found {len(remaining)})"
            )

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        if not old_key_id:
            raise RuntimeError(
                "saas-oci refuses finalization without an old key id; no token was revoked"
            )
        self._delete(provider, old_key_id)
        remaining = self._list_tokens(provider)
        if len(remaining) != 1:
            raise RuntimeError(
                "saas-oci finalization expected exactly one active auth token "
                f"(found {len(remaining)})"
            )
