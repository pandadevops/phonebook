"""cf_tunnel_creds_json_portainer consumer tests (finding #6)."""
from __future__ import annotations

import base64
import io
import json
import tarfile
from unittest.mock import patch

import pytest

from secret_rotator.consumers.cf_tunnel_creds_json_portainer import (
    CfTunnelCredsJsonPortainerConsumer,
    _build_creds_tar,
    _decode_connector_token,
)
from secret_rotator.schema import Consumer


# -- helpers --


def _connector_token(account="acct-1", tunnel="tun-1", secret="zzz") -> str:
    """Build a valid base64url-encoded connector token (mirrors CF Tunnel format)."""
    raw = json.dumps({"AccountTag": account, "TunnelID": tunnel, "TunnelSecret": secret}).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _consumer(**kw) -> Consumer:
    base = dict(
        kind="cf_tunnel_creds_json_portainer",
        portainer_base_url="https://192.168.0.240:9000",
        portainer_endpoint_id=2,
        portainer_container_name="cloudflared",
        portainer_api_key_ref="env://PORTAINER_API_KEY",
        portainer_tls_verify=False,
        portainer_creds_path="/etc/cloudflared/creds.json",
    )
    base.update(kw)
    return Consumer(**base)


class _MockResp:
    def __init__(self, status: int, body: bytes = b""):
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False


@pytest.fixture(autouse=True)
def _api_env(monkeypatch):
    monkeypatch.setenv("PORTAINER_API_KEY", "ptr_test_key")
    yield


# -- pure helpers --


def test_decode_connector_token_roundtrip():
    tok = _connector_token("acct-x", "tun-x", "sec-x")
    decoded = _decode_connector_token(tok)
    assert decoded == {"AccountTag": "acct-x", "TunnelID": "tun-x", "TunnelSecret": "sec-x"}


def test_build_creds_tar_contains_file():
    payload = b'{"k": "v"}'
    tar_bytes = _build_creds_tar("creds.json", payload)
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r") as tar:
        members = tar.getmembers()
    assert len(members) == 1
    assert members[0].name == "creds.json"
    assert members[0].size == len(payload)
    assert (members[0].mode & 0o777) == 0o600


# -- consumer.apply --


def test_dry_run_no_http():
    c = _consumer()
    with patch("urllib.request.urlopen") as m:
        s, label = CfTunnelCredsJsonPortainerConsumer().apply(c, _connector_token(), dry_run=True)
    assert s == "skipped"
    assert "dry-run" in label
    m.assert_not_called()


def test_requires_fields():
    bad = Consumer(kind="cf_tunnel_creds_json_portainer")
    with pytest.raises(ValueError, match="requires portainer_base_url"):
        CfTunnelCredsJsonPortainerConsumer().apply(bad, _connector_token())


def test_creds_path_must_be_absolute():
    c = _consumer(portainer_creds_path="relative/creds.json")
    with pytest.raises(ValueError, match="absolute"):
        CfTunnelCredsJsonPortainerConsumer().apply(c, _connector_token())


def test_happy_path_writes_and_restarts():
    """Resolve container → PUT archive → POST restart."""
    list_body = json.dumps([
        {"Id": "deadbeef", "Names": ["/cloudflared"]},
    ]).encode()
    c = _consumer()
    responses = [
        _MockResp(200, list_body),   # GET containers/json
        _MockResp(200, b""),          # PUT archive
        _MockResp(204, b""),          # POST restart
    ]
    with patch("urllib.request.urlopen", side_effect=responses) as m:
        s, label = CfTunnelCredsJsonPortainerConsumer().apply(c, _connector_token())
    assert s == "ok"
    assert "cloudflared" in label and "/etc/cloudflared/creds.json" in label
    # call assertions: container list URL, archive URL with path qs, restart URL
    calls = m.call_args_list
    list_req = calls[0][0][0]
    assert "/api/endpoints/2/docker/containers/json" in list_req.full_url
    assert list_req.method == "GET"
    archive_req = calls[1][0][0]
    assert "/api/endpoints/2/docker/containers/deadbeef/archive" in archive_req.full_url
    assert "path=" in archive_req.full_url and "%2Fetc%2Fcloudflared" in archive_req.full_url
    assert archive_req.method == "PUT"
    # archive body is tar containing creds.json
    tar_body = archive_req.data
    with tarfile.open(fileobj=io.BytesIO(tar_body), mode="r") as tar:
        names = [m_.name for m_ in tar.getmembers()]
    assert names == ["creds.json"]
    restart_req = calls[2][0][0]
    assert "/api/endpoints/2/docker/containers/deadbeef/restart" in restart_req.full_url
    assert restart_req.method == "POST"


def test_container_not_found_fails_without_restart():
    list_body = json.dumps([]).encode()
    c = _consumer()
    with patch("urllib.request.urlopen", side_effect=[_MockResp(200, list_body)]) as m:
        with pytest.raises(RuntimeError, match="not found"):
            CfTunnelCredsJsonPortainerConsumer().apply(c, _connector_token())
    # Only the list call was made — no archive, no restart
    assert m.call_count == 1


def test_ambiguous_container_name_fails():
    list_body = json.dumps([
        {"Id": "id1", "Names": ["/cloudflared"]},
        {"Id": "id2", "Names": ["/cloudflared"]},  # same exact name twice (degenerate)
    ]).encode()
    c = _consumer()
    with patch("urllib.request.urlopen", side_effect=[_MockResp(200, list_body)]):
        with pytest.raises(RuntimeError, match="ambiguous"):
            CfTunnelCredsJsonPortainerConsumer().apply(c, _connector_token())


def test_substring_only_match_rejected():
    """Docker filter returns prefix/substring matches — we must filter exact."""
    list_body = json.dumps([
        {"Id": "id-other", "Names": ["/cloudflared-old"]},   # substring match, not exact
    ]).encode()
    c = _consumer(portainer_container_name="cloudflared")
    with patch("urllib.request.urlopen", side_effect=[_MockResp(200, list_body)]):
        with pytest.raises(RuntimeError, match="not found"):
            CfTunnelCredsJsonPortainerConsumer().apply(c, _connector_token())


def test_archive_put_non_2xx_aborts_before_restart():
    list_body = json.dumps([{"Id": "ok", "Names": ["/cloudflared"]}]).encode()
    c = _consumer()
    # Archive PUT returns 500 (will surface as HTTPError handled in _http → RuntimeError)
    import urllib.error
    archive_err = urllib.error.HTTPError(
        "https://x/api/endpoints/2/docker/containers/ok/archive",
        500, "Server Error", hdrs=None, fp=None,
    )
    archive_err.read = lambda: b"boom"
    with patch("urllib.request.urlopen", side_effect=[_MockResp(200, list_body), archive_err]) as m:
        with pytest.raises(RuntimeError, match="500"):
            CfTunnelCredsJsonPortainerConsumer().apply(c, _connector_token())
    # No restart attempted
    assert m.call_count == 2


def test_restart_failure_is_warning_not_fail():
    """SSH-variant semantics: file written + restart fails → return ok with warning."""
    list_body = json.dumps([{"Id": "ok", "Names": ["/cloudflared"]}]).encode()
    c = _consumer()
    import urllib.error
    restart_err = urllib.error.HTTPError(
        "https://x/restart", 500, "Server Error", hdrs=None, fp=None,
    )
    restart_err.read = lambda: b"err"
    with patch("urllib.request.urlopen", side_effect=[_MockResp(200, list_body), _MockResp(200), restart_err]):
        s, label = CfTunnelCredsJsonPortainerConsumer().apply(c, _connector_token())
    assert s == "ok"  # file IS written; restart failure logged as warning
    assert "cloudflared" in label


def test_api_key_resolution_env_var():
    """env:// resolution path."""
    list_body = json.dumps([{"Id": "ok", "Names": ["/cloudflared"]}]).encode()
    c = _consumer(portainer_api_key_ref="env://PORTAINER_API_KEY")
    with patch("urllib.request.urlopen", side_effect=[_MockResp(200, list_body), _MockResp(200), _MockResp(204)]) as m:
        s, _ = CfTunnelCredsJsonPortainerConsumer().apply(c, _connector_token())
    assert s == "ok"
    # All requests carry X-API-Key header
    for call in m.call_args_list:
        req = call[0][0]
        assert req.get_header("X-api-key") == "ptr_test_key"


def test_registered_in_factory():
    from secret_rotator.consumers import get_consumer
    assert isinstance(
        get_consumer("cf_tunnel_creds_json_portainer"),
        CfTunnelCredsJsonPortainerConsumer,
    )
