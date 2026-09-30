"""GitLab PAT + runner verifier tests."""
from __future__ import annotations

import json
import urllib.error
from unittest.mock import patch

import pytest

from secret_rotator.schema import Verify
from secret_rotator.verifiers.gitlab_pat import GitlabPatVerifier, GitlabRunnerVerifier


class _Resp:
    def __init__(self, body, status=200):
        self._raw = json.dumps(body).encode() if isinstance(body, dict) else body
        self.status = status

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False


def test_pat_ok_when_active():
    v = Verify(kind="gitlab-pat-verify")
    body = {"id": 42, "active": True, "revoked": False, "user_id": 1}
    with patch("urllib.request.urlopen", return_value=_Resp(body)):
        s, err = GitlabPatVerifier().check(v, new_value="glpat-x")
    assert s == "ok"
    assert err is None


def test_pat_fail_when_inactive():
    v = Verify(kind="gitlab-pat-verify")
    body = {"id": 42, "active": False, "revoked": True}
    with patch("urllib.request.urlopen", return_value=_Resp(body)):
        s, err = GitlabPatVerifier().check(v, new_value="glpat-x")
    assert s == "fail"
    assert "not active" in err


def test_pat_fail_when_no_value():
    s, err = GitlabPatVerifier().check(Verify(kind="gitlab-pat-verify"), new_value=None)
    assert s == "fail"


def test_pat_fail_on_403():
    v = Verify(kind="gitlab-pat-verify")
    err = urllib.error.HTTPError("u", 403, "Forbidden", hdrs=None, fp=None)
    with patch("urllib.request.urlopen", side_effect=err):
        s, msg = GitlabPatVerifier().check(v, new_value="glpat-x")
    assert s == "fail"
    assert "http 403" in msg


def test_pat_identity_binding_user_match():
    v = Verify(kind="gitlab-pat-verify", expected_user="d8vee")
    body = {"active": True, "user": {"username": "d8vee"}, "user_id": 1}
    with patch("urllib.request.urlopen", return_value=_Resp(body)):
        s, err = GitlabPatVerifier().check(v, new_value="x")
    assert s == "ok"


def test_pat_identity_binding_mismatch():
    v = Verify(kind="gitlab-pat-verify", expected_user="d8vee")
    body = {"active": True, "user": {"username": "attacker"}, "user_id": 999}
    with patch("urllib.request.urlopen", return_value=_Resp(body)):
        s, err = GitlabPatVerifier().check(v, new_value="x")
    assert s == "fail"
    assert "user mismatch" in err
    assert "PAN-477" in err


def test_runner_verifier_ok():
    with patch("urllib.request.urlopen", return_value=_Resp({}, status=200)):
        s, err = GitlabRunnerVerifier().check(Verify(kind="gitlab-runner-verify"), new_value="glrt-x")
    assert s == "ok"


def test_runner_verifier_fail_403():
    err = urllib.error.HTTPError("u", 403, "Forbidden", hdrs=None, fp=None)
    with patch("urllib.request.urlopen", side_effect=err):
        s, msg = GitlabRunnerVerifier().check(Verify(kind="gitlab-runner-verify"), new_value="glrt-x")
    assert s == "fail"
    assert "http 403" in msg


def test_get_verifier_resolves():
    from secret_rotator.verifiers import get_verifier
    assert isinstance(get_verifier("gitlab-pat-verify"), GitlabPatVerifier)
    assert isinstance(get_verifier("gitlab-runner-verify"), GitlabRunnerVerifier)
