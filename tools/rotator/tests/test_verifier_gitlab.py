"""GitlabVarPresentVerifier tests."""
from __future__ import annotations

import json
from unittest import mock

import pytest

from secret_rotator.schema import Verify
from secret_rotator.verifiers.gitlab import GitlabVarPresentVerifier


def _mock_response(payload, status: int = 200):
    cm = mock.MagicMock()
    cm.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    cm.__enter__.return_value.status = status
    cm.__exit__.return_value = False
    return cm


@pytest.fixture
def verifier() -> GitlabVarPresentVerifier:
    return GitlabVarPresentVerifier()


@pytest.fixture
def gitlab_token_env(monkeypatch):
    monkeypatch.setenv("GITLAB_TOKEN", "fake-glpat")
    yield


def test_var_present_returns_ok(verifier, gitlab_token_env):
    resp = {"key": "ROTATOR_E2E_CANARY", "value": "***", "masked": True}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)):
        status, err = verifier.check(Verify(kind="gitlab-var-present", url="1/ROTATOR_E2E_CANARY"))
    assert status == "ok"
    assert err is None


def test_missing_url_fails(verifier, gitlab_token_env):
    status, err = verifier.check(Verify(kind="gitlab-var-present"))
    assert status == "fail"
    assert "verify.url" in err


def test_malformed_url_fails(verifier, gitlab_token_env):
    status, err = verifier.check(Verify(kind="gitlab-var-present", url="just-a-key"))
    assert status == "fail"
    assert "project_id/var_key" in err


def test_key_mismatch_fails(verifier, gitlab_token_env):
    resp = {"key": "OTHER", "value": "x"}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)):
        status, err = verifier.check(Verify(kind="gitlab-var-present", url="1/EXPECTED"))
    assert status == "fail"
    assert "key mismatch" in err


def test_http_error_fails(verifier, gitlab_token_env):
    import urllib.error
    import io
    e = urllib.error.HTTPError(url="x", code=404, msg="Not Found", hdrs={}, fp=io.BytesIO(b""))
    with mock.patch("urllib.request.urlopen", side_effect=e):
        status, err = verifier.check(Verify(kind="gitlab-var-present", url="1/X"))
    assert status == "fail"
    assert "404" in err
