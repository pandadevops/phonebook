"""cf_tunnel_creds_json consumer tests — decode token + write creds.json."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.consumers.cf_tunnel_creds_json import (
    REMOTE_SHIM,
    CfTunnelCredsJsonConsumer,
    _decode_connector_token,
)
from secret_rotator.schema import Consumer


# Sample CF connector token = base64(json({a, t, s})).
def _make_token(a="acct-X", t="tunnel-Y", s="secret-Z"):
    return base64.urlsafe_b64encode(
        json.dumps({"a": a, "t": t, "s": s}).encode()
    ).decode().rstrip("=")


def test_decode_token_happy_path():
    tok = _make_token()
    out = _decode_connector_token(tok)
    assert out == {"AccountTag": "acct-X", "TunnelID": "tunnel-Y", "TunnelSecret": "secret-Z"}


def test_decode_token_with_padding():
    """Standard base64 with = padding also works."""
    raw = base64.b64encode(json.dumps({"a": "1", "t": "2", "s": "3"}).encode()).decode()
    out = _decode_connector_token(raw)
    assert out["TunnelID"] == "2"


def test_decode_empty_raises():
    with pytest.raises(ValueError, match="empty"):
        _decode_connector_token("")


def test_decode_garbage_raises():
    with pytest.raises(ValueError, match=r"(base64|JSON|decoded)"):
        _decode_connector_token("@@@not-base64@@@")


def test_decode_missing_keys_raises():
    bad = base64.urlsafe_b64encode(json.dumps({"a": "x"}).encode()).decode().rstrip("=")
    with pytest.raises(ValueError, match="a/t/s"):
        _decode_connector_token(bad)


def test_decode_not_object_raises():
    bad = base64.urlsafe_b64encode(b'["not","an","object"]').decode().rstrip("=")
    with pytest.raises(ValueError, match="not an object"):
        _decode_connector_token(bad)


def _consumer(**kw):
    base = dict(
        kind="cf_tunnel_creds_json",
        host="d8vee@192.168.0.241",
        ssh_key="~/.ssh/n8n_pi",
        env_path="/opt/observability/cloudflared-creds.json",
        use_sudo=True,
        restart=["sudo docker restart cloudflared"],
    )
    base.update(kw)
    return Consumer(**base)


def _ok_run():
    r = MagicMock(spec=subprocess.CompletedProcess)
    r.returncode = 0
    r.stdout = "wrote /opt/observability/cloudflared-creds.json"
    r.stderr = ""
    return r


def test_apply_happy_path():
    tok = _make_token()
    with patch("subprocess.run", return_value=_ok_run()) as run:
        s, label = CfTunnelCredsJsonConsumer().apply(_consumer(), tok)
    assert s == "ok"
    assert "tunnel-Y" in label
    # First call = ssh write, second = restart.
    assert run.call_count == 2
    write_argv = run.call_args_list[0][0][0]
    assert "ssh" in write_argv[0]
    assert any("CREDS_PATH=" in a for a in write_argv)
    assert any("sudo python3" in a for a in write_argv)
    # stdin is JSON of the decoded creds.
    stdin = run.call_args_list[0][1]["input"]
    parsed = json.loads(stdin)
    assert parsed["AccountTag"] == "acct-X"
    assert parsed["TunnelSecret"] == "secret-Z"


def test_apply_no_sudo_when_unset():
    c = _consumer(use_sudo=False)
    with patch("subprocess.run", return_value=_ok_run()) as run:
        CfTunnelCredsJsonConsumer().apply(c, _make_token())
    write_argv = run.call_args_list[0][0][0]
    cmd = write_argv[-1]
    assert "sudo " not in cmd  # bare python3, no sudo prefix


def test_apply_dry_run():
    with patch("subprocess.run") as run:
        s, label = CfTunnelCredsJsonConsumer().apply(_consumer(), _make_token(), dry_run=True)
    assert s == "skipped"
    run.assert_not_called()
    assert "tunnel-Y" in label


def test_apply_rejects_empty_value():
    with pytest.raises(ValueError, match="empty"):
        CfTunnelCredsJsonConsumer().apply(_consumer(), "")


def test_apply_rejects_missing_fields():
    c = Consumer(kind="cf_tunnel_creds_json")
    with pytest.raises(ValueError, match="host"):
        CfTunnelCredsJsonConsumer().apply(c, _make_token())


def test_apply_rejects_bad_token():
    with pytest.raises(ValueError, match=r"(base64|JSON|a/t/s)"):
        CfTunnelCredsJsonConsumer().apply(_consumer(), "not-a-token")


def test_apply_ssh_failure_raises():
    bad = MagicMock(spec=subprocess.CompletedProcess)
    bad.returncode = 1
    bad.stderr = "Permission denied"
    with patch("subprocess.run", return_value=bad):
        with pytest.raises(RuntimeError, match="write failed"):
            CfTunnelCredsJsonConsumer().apply(_consumer(), _make_token())


def test_apply_restart_failure_does_not_abort(caplog):
    """restart cmd failure logs warning but returns ok (matches ssh_env)."""
    import logging
    write_ok = _ok_run()
    restart_fail = MagicMock(spec=subprocess.CompletedProcess)
    restart_fail.returncode = 1
    restart_fail.stderr = "container not found"
    with patch("subprocess.run", side_effect=[write_ok, restart_fail]):
        with caplog.at_level(logging.WARNING):
            s, _ = CfTunnelCredsJsonConsumer().apply(_consumer(), _make_token())
    assert s == "ok"
    assert any("restart command failed" in r.getMessage() for r in caplog.records)


def test_get_consumer_resolves():
    from secret_rotator.consumers import get_consumer
    assert isinstance(get_consumer("cf_tunnel_creds_json"), CfTunnelCredsJsonConsumer)


# --- shim integration tests (run shim subprocess on host filesystem) ---

def _run_shim(tmp_target_path, stdin):
    env = {**os.environ, "CREDS_PATH": str(tmp_target_path)}
    return subprocess.run(
        [sys.executable, "-c", REMOTE_SHIM],
        input=stdin, text=True, capture_output=True, env=env, check=False,
    )


def test_shim_writes_creds_atomically(tmp_path):
    target = tmp_path / "creds.json"
    body = json.dumps({"AccountTag": "a", "TunnelID": "t", "TunnelSecret": "s"})
    r = _run_shim(target, body)
    assert r.returncode == 0, r.stderr
    assert target.exists()
    written = json.loads(target.read_text())
    assert written["TunnelSecret"] == "s"
    # 0o600 perms
    assert (target.stat().st_mode & 0o777) == 0o600


def test_shim_overwrites_existing(tmp_path):
    target = tmp_path / "creds.json"
    target.write_text('{"old":"value"}')
    new = json.dumps({"AccountTag": "A", "TunnelID": "T", "TunnelSecret": "S"})
    r = _run_shim(target, new)
    assert r.returncode == 0, r.stderr
    out = json.loads(target.read_text())
    assert "old" not in out


def test_shim_rejects_empty_stdin(tmp_path):
    target = tmp_path / "creds.json"
    r = _run_shim(target, "")
    assert r.returncode == 2


def test_shim_rejects_invalid_json(tmp_path):
    target = tmp_path / "creds.json"
    r = _run_shim(target, "not-json")
    assert r.returncode == 3


def test_shim_rejects_missing_keys(tmp_path):
    target = tmp_path / "creds.json"
    r = _run_shim(target, json.dumps({"AccountTag": "a"}))
    assert r.returncode == 4
