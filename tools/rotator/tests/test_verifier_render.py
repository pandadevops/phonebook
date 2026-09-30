"""RenderEnvPresentVerifier tests."""
from __future__ import annotations

import json
from unittest import mock

import pytest

from secret_rotator.schema import Verify
from secret_rotator.verifiers.render import RenderEnvPresentVerifier


def _mock_response(payload, status: int = 200):
    cm = mock.MagicMock()
    cm.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    cm.__enter__.return_value.status = status
    cm.__exit__.return_value = False
    return cm


def _envvars(*pairs):
    return [{"envVar": {"key": k, "value": v}} for k, v in pairs]


@pytest.fixture
def verifier() -> RenderEnvPresentVerifier:
    return RenderEnvPresentVerifier()


@pytest.fixture
def render_token_env(monkeypatch):
    monkeypatch.setenv("RENDER_API_KEY", "rnd_x")
    yield


def test_present_with_value_ok(verifier, render_token_env):
    resp = _envvars(("OTHER", "x"), ("MY_KEY", "v1"))
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)):
        status, err = verifier.check(Verify(kind="render-env-present", url="srv-1/MY_KEY"))
    assert status == "ok"


def test_present_but_empty_fails(verifier, render_token_env):
    resp = _envvars(("MY_KEY", ""))
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)):
        status, err = verifier.check(Verify(kind="render-env-present", url="srv-1/MY_KEY"))
    assert status == "fail"
    assert "empty" in err


def test_not_present_fails(verifier, render_token_env):
    resp = _envvars(("OTHER", "x"))
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)):
        status, err = verifier.check(Verify(kind="render-env-present", url="srv-1/MY_KEY"))
    assert status == "fail"
    assert "not found" in err


def test_malformed_url_fails(verifier, render_token_env):
    status, err = verifier.check(Verify(kind="render-env-present", url="bad"))
    assert status == "fail"
    assert "service_id/env_key" in err


def test_token_unresolved_returns_fail(verifier, monkeypatch):
    monkeypatch.delenv("RENDER_API_KEY", raising=False)
    status, err = verifier.check(Verify(kind="render-env-present", url="srv-1/X"))
    assert status == "fail"
    assert "RENDER_API_KEY" in err
