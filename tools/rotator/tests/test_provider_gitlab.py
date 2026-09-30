"""GitLab CE PAT + runner-token provider tests.

Mocks urllib.request.urlopen at the call site (mirrors test_verifier_tg_get_me
pattern) so no live API is touched.
"""
from __future__ import annotations

import json
import os
from unittest.mock import patch

import pytest

from secret_rotator.providers.gitlab import GitlabPatProvider, GitlabRunnerTokenProvider
from secret_rotator.schema import Provider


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


@pytest.fixture(autouse=True)
def _admin_env(monkeypatch):
    monkeypatch.setenv("GITLAB_ADMIN_TOKEN", "fake-admin-pat")
    yield


def _provider(**kw):
    base = dict(
        kind="saas-gitlab",
        admin_key_ref="env://GITLAB_ADMIN_TOKEN",
        key_name="test-pat",
    )
    base.update(kw)
    return Provider(**base)


def test_create_new_pat_returns_value_and_id():
    p = _provider()
    resp = {"id": 42, "token": "glpat-newvalue", "active": True}
    with patch("urllib.request.urlopen", return_value=_Resp(resp)) as m:
        v, kid = GitlabPatProvider().create_new_value(p)
    assert v == "glpat-newvalue"
    assert kid == "42"
    # Verify request URL hits self endpoint when no gitlab_user_id set.
    req = m.call_args[0][0]
    assert "/api/v4/personal_access_tokens" in req.full_url
    assert "/users/" not in req.full_url


def test_create_uses_admin_endpoint_when_user_id_set():
    p = _provider(gitlab_user_id=7)
    resp = {"id": 99, "token": "glpat-x"}
    with patch("urllib.request.urlopen", return_value=_Resp(resp)) as m:
        GitlabPatProvider().create_new_value(p)
    req = m.call_args[0][0]
    assert "/users/7/personal_access_tokens" in req.full_url


def test_create_includes_expires_at_when_set():
    p = _provider(expires_in_days=30)
    resp = {"id": 1, "token": "x"}
    with patch("urllib.request.urlopen", return_value=_Resp(resp)) as m:
        GitlabPatProvider().create_new_value(p)
    body = json.loads(m.call_args[0][0].data.decode())
    assert "expires_at" in body
    assert body["scopes"] == ["api"]


def test_revoke_old_calls_delete():
    p = _provider()
    with patch("urllib.request.urlopen", return_value=_Resp(b"")) as m:
        GitlabPatProvider().revoke_old(p, "42")
    req = m.call_args[0][0]
    assert req.method == "DELETE"
    assert "/personal_access_tokens/42" in req.full_url


def test_revoke_old_idempotent_on_404():
    import urllib.error
    p = _provider()
    err = urllib.error.HTTPError(
        "https://gitlab.pandaops.dev/api/v4/personal_access_tokens/42",
        404, "Not Found", hdrs=None, fp=None,
    )
    err.read = lambda: b"{}"  # type: ignore
    with patch("urllib.request.urlopen", side_effect=err):
        # should not raise
        GitlabPatProvider().revoke_old(p, "42")


def test_revoke_old_skips_when_no_id():
    p = _provider()
    with patch("urllib.request.urlopen") as m:
        GitlabPatProvider().revoke_old(p, None)
    m.assert_not_called()


def test_runner_reregister_returns_new_token_and_id():
    p = Provider(
        kind="saas-gitlab-runner",
        admin_key_ref="env://GITLAB_ADMIN_TOKEN",
        gitlab_runner_type="project_type",
        gitlab_project_id=10,
        gitlab_runner_description="pi5-staging",
        gitlab_runner_tags=["pi5-staging"],
        gitlab_runner_locked=True,
        gitlab_runner_run_untagged=False,
    )
    resp = {"token": "glrt-newly-registered", "id": 99}
    with patch("urllib.request.urlopen", return_value=_Resp(resp)) as m:
        v, kid = GitlabRunnerTokenProvider().create_new_value(p)
    assert v == "glrt-newly-registered"
    assert kid == "99"  # the new runner id, not the old one
    req = m.call_args[0][0]
    assert "/api/v4/user/runners" in req.full_url
    assert req.method == "POST"
    # body asserts: runner_type + project_id + description + tag_list + locks
    body = json.loads(req.data.decode())
    assert body["runner_type"] == "project_type"
    assert body["project_id"] == 10
    assert body["description"] == "pi5-staging"
    assert body["tag_list"] == ["pi5-staging"]
    assert body["locked"] is True
    assert body["run_untagged"] is False


def test_runner_project_type_requires_project_id():
    p = Provider(
        kind="saas-gitlab-runner",
        admin_key_ref="env://GITLAB_ADMIN_TOKEN",
        gitlab_runner_type="project_type",
        gitlab_runner_description="x",
    )
    with pytest.raises(RuntimeError, match="gitlab_project_id"):
        GitlabRunnerTokenProvider().create_new_value(p)


def test_runner_group_type_requires_group_id():
    p = Provider(
        kind="saas-gitlab-runner",
        admin_key_ref="env://GITLAB_ADMIN_TOKEN",
        gitlab_runner_type="group_type",
        gitlab_runner_description="x",
    )
    with pytest.raises(RuntimeError, match="gitlab_group_id"):
        GitlabRunnerTokenProvider().create_new_value(p)


def test_runner_revoke_deletes_old_runner():
    p = Provider(
        kind="saas-gitlab-runner",
        admin_key_ref="env://GITLAB_ADMIN_TOKEN",
        gitlab_runner_type="project_type",
        gitlab_project_id=10,
    )
    with patch("urllib.request.urlopen", return_value=_Resp({})) as m:
        GitlabRunnerTokenProvider().revoke_old(p, "42")
    req = m.call_args[0][0]
    assert req.full_url.endswith("/api/v4/runners/42")
    assert req.method == "DELETE"


def test_runner_revoke_skips_when_no_id():
    p = Provider(
        kind="saas-gitlab-runner",
        admin_key_ref="env://GITLAB_ADMIN_TOKEN",
        gitlab_runner_type="project_type",
        gitlab_project_id=10,
    )
    with patch("urllib.request.urlopen") as m:
        GitlabRunnerTokenProvider().revoke_old(p, None)
    m.assert_not_called()


def test_runner_revoke_swallows_404():
    """Re-running revoke after manual cleanup should not raise."""
    import urllib.error
    p = Provider(
        kind="saas-gitlab-runner",
        admin_key_ref="env://GITLAB_ADMIN_TOKEN",
        gitlab_runner_type="project_type",
        gitlab_project_id=10,
    )
    err = urllib.error.HTTPError(
        "https://gitlab.pandaops.dev/api/v4/runners/42",
        404, "Not Found", hdrs=None, fp=None,
    )
    err.read = lambda: b"{}"  # type: ignore
    with patch("urllib.request.urlopen", side_effect=err):
        # should NOT raise — 404 means already deleted
        GitlabRunnerTokenProvider().revoke_old(p, "42")


def test_get_provider_resolves():
    from secret_rotator.providers import get_provider
    assert isinstance(get_provider("saas-gitlab"), GitlabPatProvider)
    assert isinstance(get_provider("saas-gitlab-runner"), GitlabRunnerTokenProvider)


def test_identity_probe_returns_id():
    p = _provider()
    resp = {"id": 9, "name": "old-pat", "active": True}
    with patch("urllib.request.urlopen", return_value=_Resp(resp)) as m:
        out = GitlabPatProvider().identity_probe(p, "glpat-old")
    assert out == "9"
    req = m.call_args[0][0]
    assert "/personal_access_tokens/self" in req.full_url
    assert req.method == "GET"


def test_identity_probe_returns_none_on_empty_value():
    assert GitlabPatProvider().identity_probe(_provider(), "") is None
    assert GitlabPatProvider().identity_probe(_provider(), None) is None


def test_identity_probe_returns_none_on_http_error():
    import urllib.error
    p = _provider()
    err = urllib.error.HTTPError("u", 401, "Unauthorized", hdrs=None, fp=None)
    err.read = lambda: b"{}"
    with patch("urllib.request.urlopen", side_effect=err):
        assert GitlabPatProvider().identity_probe(p, "glpat-bad") is None
