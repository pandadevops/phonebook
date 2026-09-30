"""GitlabCiVarDriftVerifier tests — GitLab API + rbw mocked, no-leak asserted."""
from __future__ import annotations

import io
import json
import urllib.error
from unittest import mock

import pytest

from secret_rotator.schema import Verify
from secret_rotator.verifiers.gitlab_ci_var_drift import (
    DRIFT,
    UNREADABLE,
    GitlabCiVarDriftVerifier,
)

SECRET = "staging-password-abc123"


def _mock_response(payload: dict, status: int = 200):
    cm = mock.MagicMock()
    cm.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    cm.__enter__.return_value.status = status
    cm.__exit__.return_value = False
    return cm


def _verify(sot: str | None = None, url: str = "10/SF_STAGING_POSTGRES_PASSWORD") -> Verify:
    v = Verify(kind="gitlab-var-drift", url=url)
    if sot:
        v.sot_vault_ref = sot
    return v


@pytest.fixture
def v():
    return GitlabCiVarDriftVerifier()


@pytest.fixture
def gl_token(monkeypatch):
    monkeypatch.setenv("GITLAB_TOKEN", "fake-glpat")
    yield


def test_ok_when_new_value_matches(v, gl_token):
    with mock.patch("urllib.request.urlopen", return_value=_mock_response({"key": "K", "value": SECRET})):
        status, detail = v.check(_verify(), SECRET)
    assert (status, detail) == ("ok", None)


def test_drift_when_new_value_differs(v, gl_token):
    with mock.patch("urllib.request.urlopen", return_value=_mock_response({"key": "K", "value": "stale-old-value"})):
        status, detail = v.check(_verify(), SECRET)
    assert status == "fail"
    assert detail == DRIFT
    assert "stale-old-value" not in detail and SECRET not in detail


def test_unreadable_masked_fails(v, gl_token):
    with mock.patch("urllib.request.urlopen", return_value=_mock_response({"key": "K", "value": "***"})):
        status, detail = v.check(_verify(), SECRET)
    assert (status, detail) == ("fail", UNREADABLE)


def test_http_error_fail_closes_safely(v, gl_token):
    err = urllib.error.HTTPError(url="x", code=403, msg="F", hdrs={}, fp=io.BytesIO(b'{}'))
    with mock.patch("urllib.request.urlopen", side_effect=err):
        status, detail = v.check(_verify(), SECRET)
    assert status == "fail"
    assert detail == "http 403"


def test_sot_vault_ref_drift_only_mode(v, gl_token, monkeypatch):
    rbw_out = mock.MagicMock()
    rbw_out.returncode = 0
    rbw_out.stdout = SECRET + "\n"
    monkeypatch.setattr(
        "secret_rotator.verifiers.gitlab_ci_var_drift.subprocess.run",
        mock.MagicMock(return_value=rbw_out),
    )
    with mock.patch("urllib.request.urlopen", return_value=_mock_response({"key": "K", "value": SECRET})):
        status, detail = v.check(_verify(sot="speak-friend-postgres-password"), None)
    assert (status, detail) == ("ok", None)


def test_sot_drift_detected(v, gl_token, monkeypatch):
    rbw_out = mock.MagicMock()
    rbw_out.returncode = 0
    rbw_out.stdout = "fresh-new-vault-value"
    monkeypatch.setattr(
        "secret_rotator.verifiers.gitlab_ci_var_drift.subprocess.run",
        mock.MagicMock(return_value=rbw_out),
    )
    with mock.patch("urllib.request.urlopen", return_value=_mock_response({"key": "K", "value": "stale-ci-value"})):
        status, detail = v.check(_verify(sot="speak-friend-postgres-password"), None)
    assert status == "fail"
    assert detail == DRIFT
    assert "fresh-new-vault-value" not in detail


def test_value_template_rendered_in_compare(v, gl_token, monkeypatch):
    rbw_out = mock.MagicMock()
    rbw_out.returncode = 0
    rbw_out.stdout = SECRET
    monkeypatch.setattr(
        "secret_rotator.verifiers.gitlab_ci_var_drift.subprocess.run",
        mock.MagicMock(return_value=rbw_out),
    )
    verify = _verify(sot="item")
    verify.value_template = "postgres://user:{value}@db:5432/db"
    with mock.patch(
        "urllib.request.urlopen",
        return_value=_mock_response(
            {"key": "K", "value": f"postgres://user:{SECRET}@db:5432/db"}
        ),
    ):
        status, detail = v.check(verify, None)
    assert (status, detail) == ("ok", None)


def test_missing_url(v, gl_token):
    status, detail = v.check(Verify(kind="gitlab-var-drift"), SECRET)
    assert status == "fail"


def test_no_sot_or_new_value(v, gl_token):
    status, detail = v.check(_verify(), None)
    assert status == "fail"
    assert SECRET not in (detail or "")


def test_nothing_printed_and_specials_absent(v, gl_token, capsys):
    """No-leak unit check: apply drift-check end-to-end for the failure
    path and assert stdout/stderr are value-free."""
    with mock.patch("urllib.request.urlopen", return_value=_mock_response({"key": "K", "value": "stale"})):
        status, detail = v.check(_verify(), SECRET)
    assert status == "fail"
    captured = capsys.readouterr()
    assert SECRET not in captured.out and SECRET not in captured.err
    assert not detail or "stale" not in detail
