"""Tests for http_get verifier (Track 2 — 2026-05-03)."""
from __future__ import annotations

from unittest.mock import patch, MagicMock

import pytest

from secret_rotator.schema import Verify
from secret_rotator.verifiers.http_get import HttpGetVerifier, _render_headers


def test_render_headers_substitutes_secret_value():
    out = _render_headers(
        {"x-api-key": "{{ secret_value }}", "anthropic-version": "2023-06-01"},
        "sk-ant-real-value",
    )
    assert out == {"x-api-key": "sk-ant-real-value", "anthropic-version": "2023-06-01"}


def test_render_headers_skips_when_value_none():
    # placeholder left as-is; no crash
    out = _render_headers({"x-api-key": "{{ secret_value }}"}, None)
    assert out == {"x-api-key": "{{ secret_value }}"}


def test_render_headers_no_template():
    out = _render_headers({"User-Agent": "rotator/1"}, "anything")
    assert out == {"User-Agent": "rotator/1"}


def test_check_missing_url_fails():
    v = Verify(kind="http_get")
    s, err = HttpGetVerifier().check(v, new_value="x")
    assert s == "fail"
    assert "url required" in err


def test_check_200_ok():
    v = Verify(
        kind="http_get",
        url="https://api.example/v1/models",
        headers={"x-api-key": "{{ secret_value }}"},
        expect_code=200,
    )
    mock_resp = MagicMock(status_code=200)
    with patch("secret_rotator.verifiers.http_get.httpx.request", return_value=mock_resp) as m:
        s, err = HttpGetVerifier().check(v, new_value="sk-real")
    assert s == "ok"
    assert err is None
    # verify headers actually rendered + request shape
    args, kwargs = m.call_args
    assert args[0] == "GET"
    assert args[1] == "https://api.example/v1/models"
    assert kwargs["headers"] == {"x-api-key": "sk-real"}


def test_check_401_fails_with_diagnostic():
    v = Verify(
        kind="http_get",
        url="https://api.example/v1/models",
        headers={"x-api-key": "{{ secret_value }}"},
        expect_code=200,
    )
    mock_resp = MagicMock(status_code=401)
    with patch("secret_rotator.verifiers.http_get.httpx.request", return_value=mock_resp):
        s, err = HttpGetVerifier().check(v, new_value="sk-stale")
    assert s == "fail"
    assert "got 401" in err
    assert "expected 200" in err


def test_expect_status_fallback_when_no_expect_code():
    v = Verify(kind="http_get", url="https://api.example", expect_status=204)
    mock_resp = MagicMock(status_code=204)
    with patch("secret_rotator.verifiers.http_get.httpx.request", return_value=mock_resp):
        s, _ = HttpGetVerifier().check(v, new_value=None)
    assert s == "ok"


def test_request_error_returns_fail():
    import httpx as _httpx
    v = Verify(kind="http_get", url="https://api.example")
    with patch("secret_rotator.verifiers.http_get.httpx.request",
               side_effect=_httpx.ConnectError("dns")):
        s, err = HttpGetVerifier().check(v, new_value="x")
    assert s == "fail"
    assert "request error" in err


# PAN-797 — method + body + body-templating support.

def test_post_with_body_passes_method_and_content():
    v = Verify(
        kind="http_get",
        url="https://api.linear.app/graphql",
        method="POST",
        headers={"Authorization": "{{ secret_value }}", "Content-Type": "application/json"},
        body='{"query":"{ viewer { id } }"}',
        expect_code=200,
    )
    mock_resp = MagicMock(status_code=200)
    with patch("secret_rotator.verifiers.http_get.httpx.request", return_value=mock_resp) as m:
        s, _ = HttpGetVerifier().check(v, new_value="lin_api_xyz")
    assert s == "ok"
    args, kwargs = m.call_args
    assert args[0] == "POST"
    assert kwargs["headers"]["Authorization"] == "lin_api_xyz"
    assert kwargs["content"] == b'{"query":"{ viewer { id } }"}'


def test_body_template_substituted_with_secret_value():
    v = Verify(
        kind="http_get",
        url="https://api.example/auth",
        method="POST",
        body='{"token":"{{ secret_value }}"}',
        expect_code=200,
    )
    mock_resp = MagicMock(status_code=200)
    with patch("secret_rotator.verifiers.http_get.httpx.request", return_value=mock_resp) as m:
        s, _ = HttpGetVerifier().check(v, new_value="real-secret-42")
    assert s == "ok"
    _, kwargs = m.call_args
    assert kwargs["content"] == b'{"token":"real-secret-42"}'


def test_get_request_without_body_passes_content_none():
    v = Verify(
        kind="http_get",
        url="https://api.example/v1/models",
        headers={"x-api-key": "{{ secret_value }}"},
        expect_code=200,
    )
    mock_resp = MagicMock(status_code=200)
    with patch("secret_rotator.verifiers.http_get.httpx.request", return_value=mock_resp) as m:
        s, _ = HttpGetVerifier().check(v, new_value="sk-x")
    assert s == "ok"
    _, kwargs = m.call_args
    assert kwargs["content"] is None
    args, _ = m.call_args
    assert args[0] == "GET"


def test_check_403_falls_back_to_ipv4_and_succeeds():
    v = Verify(
        kind="http_get",
        url="https://registry.npmjs.org/-/whoami",
        headers={"Authorization": "Bearer {{ secret_value }}"},
        expect_code=200,
    )
    with (
        patch("secret_rotator.verifiers.http_get.httpx.request", return_value=MagicMock(status_code=403)),
        patch("secret_rotator.verifiers.http_get._request_ipv4", return_value=MagicMock(status_code=200)) as m4,
    ):
        s, err = HttpGetVerifier().check(v, new_value="npm_test")
    assert s == "ok"
    assert err is None
    assert m4.call_count == 1


def test_check_401_does_not_trigger_ipv4_fallback():
    v = Verify(
        kind="http_get",
        url="https://registry.npmjs.org/-/whoami",
        headers={"Authorization": "Bearer {{ secret_value }}"},
        expect_code=200,
    )
    with (
        patch("secret_rotator.verifiers.http_get.httpx.request", return_value=MagicMock(status_code=401)),
        patch("secret_rotator.verifiers.http_get._request_ipv4") as m4,
        patch("secret_rotator.verifiers.http_get.time.sleep"),
    ):
        s, err = HttpGetVerifier().check(v, new_value="npm_bad")
    assert s == "fail"
    assert "got 401" in err
    assert m4.call_count == 0
