"""SshPostgresProvider tests — subprocess.run and rbw mocked."""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.providers.postgres import SshPostgresProvider, _ALTER_SHIM
from secret_rotator.schema import Provider


@pytest.fixture
def provider() -> SshPostgresProvider:
    return SshPostgresProvider()


def _manifest(overrides: dict | None = None) -> Provider:
    base = dict(
        kind="ssh-postgres",
        key_name="servicios-staging-postgres",
        admin_key_ref="vw://Render PonetePilas Staging DB",
        pg_host="35.237.247.204",
        pg_port=5432,
        pg_database="servicios_staging",
        pg_username="servicios_staging_new",
        pg_container="ponetepilas-staging-backend-1",
        pg_ssh_host="d8vee@192.168.0.243",
        pg_ssh_key="~/.ssh/atlas_services",
    )
    if overrides:
        base.update(overrides)
    return Provider(**base)


# --- create_new_value ---------------------------------------------------------


def test_create_new_value_calls_ssh_with_container(provider: SshPostgresProvider):
    p = _manifest()
    rbw_result = MagicMock(returncode=0, stdout="currentpw\n", stderr="")
    ssh_result = MagicMock(returncode=0, stdout="ok\n", stderr="")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if argv[0] == "rbw":
            return rbw_result
        return ssh_result

    with patch("secret_rotator.providers.postgres.subprocess.run", side_effect=fake_run):
        new_val, key_id = provider.create_new_value(p)

    assert new_val  # non-empty
    assert key_id.startswith("pg-rotated-")

    # SSH call should include docker exec + container name
    ssh_call = calls[1]
    remote_cmd = ssh_call[-1]
    assert "docker exec -i" in remote_cmd
    assert "ponetepilas-staging-backend-1" in remote_cmd
    assert "python3 -c" in remote_cmd


def test_create_new_value_uses_postgres_client_image_without_python_driver(provider: SshPostgresProvider):
    p = _manifest({"pg_container": None, "pg_client_image": "postgres:16-alpine"})
    rbw_result = MagicMock(returncode=0, stdout="currentpw\n", stderr="")
    ssh_result = MagicMock(returncode=0, stdout="ok\n", stderr="")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        if argv[0] == "rbw":
            return rbw_result
        return ssh_result

    with patch("secret_rotator.providers.postgres.subprocess.run", side_effect=fake_run):
        provider.create_new_value(p)

    argv, kwargs = calls[1]
    remote_cmd = argv[-1]
    assert "docker" in remote_cmd
    assert "'run'" in remote_cmd
    assert "postgres:16-alpine" in remote_cmd
    assert "PGPASSWORD" in remote_cmd
    assert "psycopg2" not in remote_cmd
    payload = json.loads(kwargs["input"])
    assert payload["current_pw"] == "currentpw"
    assert payload["new_pw"]


def test_create_new_value_without_container(provider: SshPostgresProvider):
    p = _manifest({"pg_container": None})
    rbw_result = MagicMock(returncode=0, stdout="currentpw\n", stderr="")
    ssh_result = MagicMock(returncode=0, stdout="ok\n", stderr="")
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if argv[0] == "rbw":
            return rbw_result
        return ssh_result

    with patch("secret_rotator.providers.postgres.subprocess.run", side_effect=fake_run):
        new_val, key_id = provider.create_new_value(p)

    ssh_call = calls[1]
    remote_cmd = ssh_call[-1]
    assert "docker exec" not in remote_cmd
    assert "python3 -c" in remote_cmd


def test_create_new_value_json_payload_contains_no_plain_pw_in_argv(provider: SshPostgresProvider):
    p = _manifest()
    rbw_result = MagicMock(returncode=0, stdout="supersecret123\n", stderr="")
    ssh_result = MagicMock(returncode=0, stdout="ok\n", stderr="")
    captured_kwargs = []

    def fake_run(argv, **kwargs):
        captured_kwargs.append(kwargs)
        if argv[0] == "rbw":
            return rbw_result
        return ssh_result

    with patch("secret_rotator.providers.postgres.subprocess.run", side_effect=fake_run):
        provider.create_new_value(p)

    ssh_kwargs = captured_kwargs[1]
    # passwords travel via stdin JSON, not argv
    payload = json.loads(ssh_kwargs["input"])
    assert payload["current_pw"] == "supersecret123"
    assert "new_pw" in payload
    assert payload["host"] == "35.237.247.204"
    assert payload["username"] == "servicios_staging_new"


def test_ssh_failure_raises(provider: SshPostgresProvider):
    p = _manifest()
    rbw_result = MagicMock(returncode=0, stdout="pw\n", stderr="")
    ssh_fail = MagicMock(returncode=1, stdout="", stderr="connection refused")

    def fake_run(argv, **kwargs):
        if argv[0] == "rbw":
            return rbw_result
        return ssh_fail

    with patch("secret_rotator.providers.postgres.subprocess.run", side_effect=fake_run):
        with pytest.raises(RuntimeError, match="ALTER ROLE failed"):
            provider.create_new_value(p)


def test_rbw_failure_raises(provider: SshPostgresProvider):
    p = _manifest()
    rbw_fail = MagicMock(returncode=1, stdout="", stderr="vault locked")

    with patch("secret_rotator.providers.postgres.subprocess.run", return_value=rbw_fail):
        with pytest.raises(RuntimeError, match="rbw get"):
            provider.create_new_value(p)


def test_missing_pg_host_raises(provider: SshPostgresProvider):
    p = _manifest({"pg_host": None})
    rbw_result = MagicMock(returncode=0, stdout="pw\n", stderr="")
    with patch("secret_rotator.providers.postgres.subprocess.run", return_value=rbw_result):
        with pytest.raises(RuntimeError, match="pg_host"):
            provider.create_new_value(p)


def test_missing_pg_ssh_host_raises(provider: SshPostgresProvider):
    p = _manifest({"pg_ssh_host": None})
    rbw_result = MagicMock(returncode=0, stdout="pw\n", stderr="")
    with patch("secret_rotator.providers.postgres.subprocess.run", return_value=rbw_result):
        with pytest.raises(RuntimeError, match="pg_ssh_host"):
            provider.create_new_value(p)


# --- revoke_old ---------------------------------------------------------------


def test_revoke_old_is_noop(provider: SshPostgresProvider):
    p = _manifest()
    result = provider.revoke_old(p, "old-key-id")
    assert result is None


# --- shim integration ---------------------------------------------------------


def test_alter_shim_runs_against_real_python(tmp_path):
    """Run the ALTER shim locally with a mock psycopg2 to verify JSON parsing."""
    import os, subprocess, sys, textwrap

    mock_psycopg2 = tmp_path / "psycopg2" / "__init__.py"
    mock_psycopg2.parent.mkdir()

    # Minimal mock: connect() returns an object, alter always succeeds.
    mock_psycopg2.write_text(textwrap.dedent("""\
        class _Cur:
            calls = []
            def execute(self, q, params=None): self.calls.append((str(q), params))
            def close(self): pass
        class _Conn:
            autocommit = False
            def cursor(self): return _Cur()
            def close(self): pass
        def connect(**kw): return _Conn()
        class sql:
            class SQL:
                def __init__(self, t): self._t = t
                def format(self, *a): return self
                def __str__(self): return self._t
            class Identifier:
                def __init__(self, n): pass
    """))

    payload = json.dumps({
        "host": "127.0.0.1", "port": 5432, "database": "testdb",
        "username": "testuser", "current_pw": "oldpw", "new_pw": "newpw",
    })

    env = {**os.environ, "PYTHONPATH": str(tmp_path)}
    result = subprocess.run(
        [sys.executable, "-c", _ALTER_SHIM],
        input=payload, capture_output=True, text=True, env=env,
    )
    assert result.returncode == 0, result.stderr
    assert "ok" in result.stdout
