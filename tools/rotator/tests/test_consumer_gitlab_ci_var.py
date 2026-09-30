"""GitlabCiVarConsumer tests — all GitLab API calls mocked."""
from __future__ import annotations

import json
from unittest import mock

import pytest

from secret_rotator.consumers.gitlab_ci_var import GitlabCiVarConsumer
from secret_rotator.schema import Consumer


def _mock_response(payload: dict, status: int = 200):
    cm = mock.MagicMock()
    cm.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    cm.__enter__.return_value.status = status
    cm.__exit__.return_value = False
    return cm


@pytest.fixture
def consumer() -> GitlabCiVarConsumer:
    return GitlabCiVarConsumer()


@pytest.fixture
def gitlab_token_env(monkeypatch):
    monkeypatch.setenv("GITLAB_TOKEN", "fake-glpat")
    yield


def test_apply_puts_variable(consumer, gitlab_token_env):
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="ROTATOR_E2E_CANARY")
    resp = {"key": "ROTATOR_E2E_CANARY", "value": "***", "masked": True, "protected": False}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        status, label = consumer.apply(c, "new-secret-value-32bytes")
    assert status == "ok"
    assert label == "gitlab:1/ROTATOR_E2E_CANARY"
    req = urlopen.call_args.args[0]
    assert req.method == "PUT"
    assert "/api/v4/projects/1/variables/ROTATOR_E2E_CANARY" in req.full_url
    assert req.headers["Private-token"] == "fake-glpat"
    body = json.loads(req.data.decode())
    assert body["value"] == "new-secret-value-32bytes"
    assert body["masked"] is True
    assert body["protected"] is False


def test_dry_run_skips_http(consumer, gitlab_token_env):
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="X")
    with mock.patch("urllib.request.urlopen") as urlopen:
        status, label = consumer.apply(c, "value", dry_run=True)
    assert status == "skipped"
    assert label == "gitlab:1/X"
    urlopen.assert_not_called()


def test_missing_project_id_rejected(consumer, gitlab_token_env):
    c = Consumer(kind="gitlab-ci-var", gitlab_var_key="X")
    with pytest.raises(ValueError, match="gitlab_project_id"):
        consumer.apply(c, "value")


def test_missing_var_key_rejected(consumer, gitlab_token_env):
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1)
    with pytest.raises(ValueError, match="gitlab_var_key"):
        consumer.apply(c, "value")


def test_value_template_renders(consumer, gitlab_token_env):
    """PAN-492: value_template renders {value} so CI var matches ssh_env file."""
    c = Consumer(
        kind="gitlab-ci-var",
        gitlab_project_id=6,
        gitlab_var_key="DATABASE_URL",
        value_template="postgresql://user:{value}@host:5432/db",
    )
    resp = {"key": "DATABASE_URL"}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        consumer.apply(c, "rawpass")
    body = json.loads(urlopen.call_args.args[0].data.decode())
    assert body["value"] == "postgresql://user:rawpass@host:5432/db"


def test_environment_scope_included(consumer, gitlab_token_env):
    c = Consumer(
        kind="gitlab-ci-var",
        gitlab_project_id=6,
        gitlab_var_key="STAGING_TOKEN",
        gitlab_var_environment_scope="staging",
    )
    resp = {"key": "STAGING_TOKEN"}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        consumer.apply(c, "v")
    body = json.loads(urlopen.call_args.args[0].data.decode())
    assert body["environment_scope"] == "staging"


def test_var_key_url_encoded(consumer, gitlab_token_env):
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="WEIRD/KEY+NAME")
    resp = {"key": "WEIRD/KEY+NAME"}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        consumer.apply(c, "v")
    req = urlopen.call_args.args[0]
    assert "WEIRD%2FKEY%2BNAME" in req.full_url


def test_token_unresolved_raises(consumer, monkeypatch):
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    # Force `security` lookup to fail by mocking subprocess.run
    fail = mock.MagicMock()
    fail.returncode = 1
    fail.stdout = ""
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="K")
    with mock.patch("secret_rotator.consumers.gitlab_ci_var.subprocess.run", return_value=fail):
        with pytest.raises(RuntimeError, match="token unresolved"):
            consumer.apply(c, "v")


def test_api_error_propagates(consumer, gitlab_token_env):
    import urllib.error
    import io
    err = urllib.error.HTTPError(
        url="https://gitlab.pandaops.dev/api/v4/projects/1/variables/X",
        code=403,
        msg="Forbidden",
        hdrs={},
        fp=io.BytesIO(b'{"message":"403 Forbidden"}'),
    )
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="X")
    with mock.patch("urllib.request.urlopen", side_effect=err):
        with pytest.raises(RuntimeError, match="403"):
            consumer.apply(c, "v")


def test_base_url_override(consumer, gitlab_token_env, monkeypatch):
    monkeypatch.setenv("GITLAB_BASE_URL", "https://gitlab.com")
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=42, gitlab_var_key="X")
    resp = {"key": "X"}
    with mock.patch("urllib.request.urlopen", return_value=_mock_response(resp)) as urlopen:
        consumer.apply(c, "v")
    req = urlopen.call_args.args[0]
    assert req.full_url.startswith("https://gitlab.com/")


def test_put_404_falls_back_to_post(consumer, gitlab_token_env):
    """First rotation: var absent → GET 404 → PUT 404 → POST creates it."""
    import urllib.error
    import io
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="NEW_KEY")
    not_found = urllib.error.HTTPError(
        url="x", code=404, msg="Not Found", hdrs={}, fp=io.BytesIO(b'{"message":"404 Variable Not Found"}')
    )
    create_resp = {"key": "NEW_KEY", "value": "***"}
    with mock.patch(
        "urllib.request.urlopen",
        side_effect=[not_found, not_found, _mock_response(create_resp)],
    ) as urlopen:
        status, label = consumer.apply(c, "secret")
    assert status == "ok"
    assert urlopen.call_count == 3
    first, second, third = (
        urlopen.call_args_list[0].args[0],
        urlopen.call_args_list[1].args[0],
        urlopen.call_args_list[2].args[0],
    )
    assert first.method == "GET"
    assert second.method == "PUT"
    assert third.method == "POST"
    assert third.full_url.endswith("/api/v4/projects/1/variables")
    body = json.loads(third.data.decode())
    assert body["key"] == "NEW_KEY"
    assert body["value"] == "secret"


def test_put_non_404_error_still_raises(consumer, gitlab_token_env):
    """403 etc shouldn't fall through to POST."""
    import urllib.error
    import io
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="X")
    forbidden = urllib.error.HTTPError(
        url="x", code=403, msg="Forbidden", hdrs={}, fp=io.BytesIO(b'{}')
    )
    with mock.patch("urllib.request.urlopen", side_effect=forbidden):
        with pytest.raises(RuntimeError, match="403"):
            consumer.apply(c, "v")


def test_flags_preserved_from_get(consumer, gitlab_token_env, capsys):
    """PAN-1147: masked/protected/environment_scope survive a rotation when the
    consumer leaves them unset — flags come from the GET, not class defaults."""
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="K")
    get_resp = {
        "key": "K",
        "value": "old-value",
        "masked": True,
        "protected": True,
        "environment_scope": "staging",
    }
    put_resp = dict(get_resp)
    with mock.patch(
        "urllib.request.urlopen",
        side_effect=[_mock_response(get_resp), _mock_response(put_resp)],
    ) as urlopen:
        status, _ = consumer.apply(c, "fresh-rotated-value-xyz")
    assert status == "ok"
    assert urlopen.call_count == 2
    assert urlopen.call_args_list[0].args[0].method == "GET"
    put_req = urlopen.call_args_list[1].args[0]
    assert put_req.method == "PUT"
    body = json.loads(put_req.data.decode())
    assert body["masked"] is True          # preserved from GET (would default True anyway)
    assert body["protected"] is True       # preserved from GET (class default was False)
    body = json.loads(put_req.data.decode())
    assert body["masked"] is True          # preserved from GET (would default True anyway)
    assert body["protected"] is True       # preserved from GET (class default was False)
    assert body["environment_scope"] == "staging"
    assert body["value"] == "fresh-rotated-value-xyz"
    captured = capsys.readouterr()
    assert "fresh-rotated-value-xyz" not in captured.out
    assert "fresh-rotated-value-xyz" not in captured.err


def test_consumer_override_beats_get(consumer, gitlab_token_env):
    """Explicit consumer masked/protected win over the stored flags."""
    c = Consumer(
        kind="gitlab-ci-var",
        gitlab_project_id=1,
        gitlab_var_key="K",
        masked=False,
    )
    get_resp = {"key": "K", "value": "old", "masked": True, "protected": False}
    with mock.patch(
        "urllib.request.urlopen",
        side_effect=[_mock_response(get_resp), _mock_response(get_resp)],
    ) as urlopen:
        consumer.apply(c, "v2")
    body = json.loads(urlopen.call_args_list[1].args[0].data.decode())
    assert body["masked"] is False
    assert body["protected"] is False


def test_get_404_uses_defaults(consumer, gitlab_token_env):
    """Brand-new var: GET 404 → consumer defaults (masked=True, protected=False)."""
    import urllib.error
    import io
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="NEW")
    not_found = urllib.error.HTTPError(url="x", code=404, msg="nf", hdrs={}, fp=io.BytesIO(b'{}'))
    with mock.patch(
        "urllib.request.urlopen",
        side_effect=[not_found, _mock_response({"key": "NEW"})],
    ) as urlopen:
        consumer.apply(c, "v")
    body = json.loads(urlopen.call_args_list[1].args[0].data.decode())
    assert body["masked"] is True
    assert body["protected"] is False


def test_get_error_falls_back_to_consumer_flags(consumer, gitlab_token_env, caplog):
    """GET 403 → warn + proceed with consumer-declared flags (no fail-close)."""
    import urllib.error
    import io
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="K")
    forbidden = urllib.error.HTTPError(url="x", code=403, msg="F", hdrs={}, fp=io.BytesIO(b'{}'))
    with mock.patch(
        "urllib.request.urlopen",
        side_effect=[forbidden, _mock_response({"key": "K"})],
    ) as urlopen:
        status, _ = consumer.apply(c, "v")
    assert status == "ok"
    body = json.loads(urlopen.call_args_list[1].args[0].data.decode())
    assert body["masked"] is True
    assert body["protected"] is False


def test_error_messages_never_contain_secret(consumer, gitlab_token_env, capsys):
    """No-leak invariant: even on API failure, neither the raised message nor
    stdout/stderr carries the rotated value (PUT body intentionally holds it)."""
    import urllib.error
    import io
    SECRET = "super-secret-rotated-value-do-not-echo"
    c = Consumer(kind="gitlab-ci-var", gitlab_project_id=1, gitlab_var_key="X")
    forbidden = urllib.error.HTTPError(
        url="x", code=400, msg="Bad", hdrs={}, fp=io.BytesIO(b'{"message":"value is invalid: <fragment>"}')
    )
    with mock.patch("urllib.request.urlopen", side_effect=forbidden):
        with pytest.raises(RuntimeError) as ei:
            consumer.apply(c, SECRET)
    assert SECRET not in str(ei.value)
    assert "<fragment>" not in str(ei.value)
    captured = capsys.readouterr()
    assert SECRET not in captured.out
    assert SECRET not in captured.err
