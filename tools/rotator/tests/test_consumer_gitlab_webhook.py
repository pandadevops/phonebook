"""gitlab_webhook consumer tests (PAN-1090)."""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from secret_rotator.consumers.gitlab_webhook import GitlabWebhookConsumer
from secret_rotator.schema import Consumer


class _Resp:
    def __init__(self, body, status=200):
        self._raw = json.dumps(body).encode()
        self.status = status

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False


@pytest.fixture(autouse=True)
def _admin_env(monkeypatch):
    monkeypatch.setenv("GITLAB_ADMIN_TOKEN", "fake-pat")
    yield


def _consumer(**kw) -> Consumer:
    base = dict(
        kind="gitlab_webhook",
        token_ref="env://GITLAB_ADMIN_TOKEN",
        gitlab_webhook_id=30,
        gitlab_webhook_project_path="pandadevops/claude-config",
    )
    base.update(kw)
    return Consumer(**base)


def test_requires_hook_id():
    c = Consumer(
        kind="gitlab_webhook",
        token_ref="env://GITLAB_ADMIN_TOKEN",
        gitlab_webhook_project_path="pandadevops/x",
    )
    with pytest.raises(ValueError, match="gitlab_webhook_id"):
        GitlabWebhookConsumer().apply(c, "newsecret")


def test_requires_project_path():
    c = Consumer(
        kind="gitlab_webhook",
        token_ref="env://GITLAB_ADMIN_TOKEN",
        gitlab_webhook_id=30,
    )
    with pytest.raises(ValueError, match="gitlab_webhook_project_path"):
        GitlabWebhookConsumer().apply(c, "newsecret")


def test_refuses_empty_value():
    c = _consumer()
    with pytest.raises(ValueError, match="refuses empty value"):
        GitlabWebhookConsumer().apply(c, "")


def test_dry_run_no_http():
    c = _consumer()
    with patch("urllib.request.urlopen") as m:
        s, label = GitlabWebhookConsumer().apply(c, "newsecret", dry_run=True)
    assert s == "skipped"
    assert "dry-run" in label
    m.assert_not_called()


def test_happy_path_puts_to_correct_url():
    """Project path is url-encoded; PUT carries new token in JSON body."""
    c = _consumer()
    with patch("urllib.request.urlopen", return_value=_Resp({"id": 30, "token": "***"})) as m:
        s, label = GitlabWebhookConsumer().apply(c, "newsecret")
    assert s == "ok"
    assert "/projects/pandadevops/claude-config/hooks/30" in label
    req = m.call_args[0][0]
    assert req.method == "PUT"
    # URL has URL-encoded project path
    assert "/api/v4/projects/pandadevops%2Fclaude-config/hooks/30" in req.full_url
    # Body carries the new token
    body = json.loads(req.data.decode())
    assert body == {"token": "newsecret"}
    # PRIVATE-TOKEN header set
    assert req.get_header("Private-token") == "fake-pat"


def test_404_aborts_no_retry():
    """404 = hook missing → fail-closed (no auto-create)."""
    import urllib.error
    err = urllib.error.HTTPError(
        "https://gitlab/api/v4/projects/x/hooks/30",
        404, "Not Found", hdrs=None, fp=None,
    )
    err.read = lambda: b'{"message":"404 Not Found"}'
    c = _consumer()
    with patch("urllib.request.urlopen", side_effect=err) as m:
        with pytest.raises(RuntimeError, match="404"):
            GitlabWebhookConsumer().apply(c, "newsecret")
    # Only ONE call — no retry on 4xx
    assert m.call_count == 1


def test_401_aborts_no_retry():
    import urllib.error
    err = urllib.error.HTTPError(
        "https://gitlab/x", 401, "Unauthorized", hdrs=None, fp=None,
    )
    err.read = lambda: b'{"message":"401 Unauthorized"}'
    c = _consumer()
    with patch("urllib.request.urlopen", side_effect=err) as m:
        with pytest.raises(RuntimeError, match="401"):
            GitlabWebhookConsumer().apply(c, "newsecret")
    assert m.call_count == 1


def test_403_aborts_no_retry():
    import urllib.error
    err = urllib.error.HTTPError(
        "https://gitlab/x", 403, "Forbidden", hdrs=None, fp=None,
    )
    err.read = lambda: b'{"message":"insufficient_scope"}'
    c = _consumer()
    with patch("urllib.request.urlopen", side_effect=err) as m:
        with pytest.raises(RuntimeError, match="403"):
            GitlabWebhookConsumer().apply(c, "newsecret")
    assert m.call_count == 1


def test_5xx_retries_once_then_fails():
    """5xx → retry once → still fails → abort."""
    import urllib.error
    err = urllib.error.HTTPError(
        "https://gitlab/x", 503, "Service Unavailable", hdrs=None, fp=None,
    )
    err.read = lambda: b'{"message":"upstream"}'
    c = _consumer()
    with patch("urllib.request.urlopen", side_effect=[err, err]) as m:
        with pytest.raises(RuntimeError, match="503"):
            GitlabWebhookConsumer().apply(c, "newsecret")
    # 2 attempts: original + 1 retry
    assert m.call_count == 2


def test_5xx_then_success_recovers():
    """5xx → retry once → success → OK."""
    import urllib.error
    err = urllib.error.HTTPError(
        "https://gitlab/x", 502, "Bad Gateway", hdrs=None, fp=None,
    )
    err.read = lambda: b'{"message":"upstream"}'
    c = _consumer()
    with patch("urllib.request.urlopen", side_effect=[err, _Resp({"id": 30, "token": "***"})]) as m:
        s, label = GitlabWebhookConsumer().apply(c, "newsecret")
    assert s == "ok"
    assert m.call_count == 2


def test_uses_default_base_url_when_unset(monkeypatch):
    monkeypatch.delenv("PHONEBOOK_GITLAB_URL", raising=False)
    c = _consumer(gitlab_webhook_base_url=None)
    with patch("urllib.request.urlopen", return_value=_Resp({"id": 30})) as m:
        GitlabWebhookConsumer().apply(c, "newsecret")
    req = m.call_args[0][0]
    assert req.full_url.startswith("https://gitlab.com/")


def test_custom_base_url_honored():
    c = _consumer(gitlab_webhook_base_url="https://gitlab.example.com")
    with patch("urllib.request.urlopen", return_value=_Resp({"id": 30})) as m:
        GitlabWebhookConsumer().apply(c, "newsecret")
    req = m.call_args[0][0]
    assert req.full_url.startswith("https://gitlab.example.com/")


def test_factory_resolves():
    from secret_rotator.consumers import get_consumer
    assert isinstance(get_consumer("gitlab_webhook"), GitlabWebhookConsumer)
