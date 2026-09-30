"""RenderEnvConsumer tests — all Render API calls mocked."""
from __future__ import annotations

import json
from unittest import mock

import pytest

from secret_rotator.consumers.render_env import RenderEnvConsumer
from secret_rotator.schema import Consumer


def _mock_response(payload, status: int = 200):
    cm = mock.MagicMock()
    cm.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    cm.__enter__.return_value.status = status
    cm.__exit__.return_value = False
    return cm


def _existing_envvars(*pairs):
    """Build Render's GET shape: [{"envVar": {"key": k, "value": v}}, ...]"""
    return [{"envVar": {"key": k, "value": v}} for k, v in pairs]


@pytest.fixture
def consumer() -> RenderEnvConsumer:
    return RenderEnvConsumer()


@pytest.fixture
def render_token_env(monkeypatch):
    monkeypatch.setenv("RENDER_API_KEY", "rnd_fake_key")
    yield


def test_apply_swaps_existing_key(consumer, render_token_env):
    c = Consumer(kind="render-env", service_id="srv-abc", env_var="DB_PASS")
    list_resp = _existing_envvars(("DB_PASS", "old"), ("OTHER", "keep"))
    put_resp = []
    with mock.patch(
        "urllib.request.urlopen",
        side_effect=[_mock_response(list_resp), _mock_response(put_resp)],
    ) as urlopen:
        status, label = consumer.apply(c, "new-secret")
    assert status == "ok"
    assert label == "render:srv-abc/DB_PASS"

    # Check PUT call
    put_call = urlopen.call_args_list[1]
    put_req = put_call.args[0]
    assert put_req.method == "PUT"
    body = json.loads(put_req.data.decode())
    pairs = {e["key"]: e["value"] for e in body}
    assert pairs == {"DB_PASS": "new-secret", "OTHER": "keep"}


def test_apply_appends_when_key_missing(consumer, render_token_env):
    c = Consumer(kind="render-env", service_id="srv-abc", env_var="NEW_KEY")
    list_resp = _existing_envvars(("OTHER", "keep"))
    with mock.patch(
        "urllib.request.urlopen",
        side_effect=[_mock_response(list_resp), _mock_response([])],
    ) as urlopen:
        consumer.apply(c, "fresh")
    body = json.loads(urlopen.call_args_list[1].args[0].data.decode())
    pairs = {e["key"]: e["value"] for e in body}
    assert pairs == {"OTHER": "keep", "NEW_KEY": "fresh"}


def test_dry_run_skips_http(consumer, render_token_env):
    c = Consumer(kind="render-env", service_id="srv-1", env_var="X")
    with mock.patch("urllib.request.urlopen") as urlopen:
        status, label = consumer.apply(c, "v", dry_run=True)
    assert status == "skipped"
    assert label == "render:srv-1/X"
    urlopen.assert_not_called()


def test_missing_service_id_rejected(consumer, render_token_env):
    c = Consumer(kind="render-env", env_var="X")
    with pytest.raises(ValueError, match="service_id"):
        consumer.apply(c, "v")


def test_missing_env_var_rejected(consumer, render_token_env):
    c = Consumer(kind="render-env", service_id="srv-1")
    with pytest.raises(ValueError, match="env_var"):
        consumer.apply(c, "v")


def test_token_unresolved_raises(consumer, monkeypatch):
    monkeypatch.delenv("RENDER_API_KEY", raising=False)
    c = Consumer(kind="render-env", service_id="srv-1", env_var="X")
    # Mock GET to avoid hitting net before token check.
    with mock.patch("urllib.request.urlopen") as urlopen:
        with pytest.raises(RuntimeError, match="RENDER_API_KEY"):
            consumer.apply(c, "v")
    urlopen.assert_not_called()


def test_get_unexpected_shape_raises(consumer, render_token_env):
    c = Consumer(kind="render-env", service_id="srv-1", env_var="X")
    with mock.patch(
        "urllib.request.urlopen",
        return_value=_mock_response({"unexpected": "object"}),
    ):
        with pytest.raises(RuntimeError, match="unexpected shape"):
            consumer.apply(c, "v")


def test_api_error_propagates(consumer, render_token_env):
    import urllib.error
    import io
    c = Consumer(kind="render-env", service_id="srv-1", env_var="X")
    err = urllib.error.HTTPError(
        url="https://api.render.com/v1/services/srv-1/env-vars",
        code=401,
        msg="Unauthorized",
        hdrs={},
        fp=io.BytesIO(b'{"message":"unauthorized"}'),
    )
    with mock.patch("urllib.request.urlopen", side_effect=err):
        with pytest.raises(RuntimeError, match="401"):
            consumer.apply(c, "v")


def test_authorization_header_set(consumer, render_token_env):
    c = Consumer(kind="render-env", service_id="srv-1", env_var="X")
    list_resp = _existing_envvars(("X", "old"))
    with mock.patch(
        "urllib.request.urlopen",
        side_effect=[_mock_response(list_resp), _mock_response([])],
    ) as urlopen:
        consumer.apply(c, "new")
    for call in urlopen.call_args_list:
        req = call.args[0]
        assert req.headers["Authorization"] == "Bearer rnd_fake_key"
