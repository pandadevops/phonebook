"""http_get verifier — HTTP request with templated headers + optional body.

Despite the legacy name, this verifier supports any HTTP method (GET default).
Headers and `body` (PAN-797) may include `{{ secret_value }}` placeholders
that get rendered with the just-rotated value. Used to confirm a
freshly-written API key actually authenticates against the provider.

Example manifest block (GET — Anthropic-style header auth):

    verify:
      kind: http_get
      url: https://api.anthropic.com/v1/models?limit=1
      headers:
        x-api-key: '{{ secret_value }}'
        anthropic-version: '2023-06-01'
      expect_code: 200

Example (POST — Linear GraphQL viewer query):

    verify:
      kind: http_get
      url: https://api.linear.app/graphql
      method: POST
      headers:
        Authorization: '{{ secret_value }}'
        Content-Type: application/json
      body: '{"query":"{ viewer { id } }"}'
      expect_code: 200
"""
from __future__ import annotations

import time

import httpx

from secret_rotator.schema import Verify


_PLACEHOLDER = "{{ secret_value }}"


def _render(template: str, value: str | None) -> str:
    if value is not None and _PLACEHOLDER in template:
        return template.replace(_PLACEHOLDER, value)
    return template


def _render_headers(template: dict[str, str], value: str | None) -> dict[str, str]:
    return {k: _render(v, value) for k, v in template.items()}


def _request_ipv4(
    method: str,
    url: str,
    headers: dict[str, str],
    content: bytes | None,
    timeout: float,
) -> httpx.Response:
    """Retry over IPv4 when an endpoint returns 403 (e.g. IPv4-allowlisted CDN/API)."""
    with httpx.Client(transport=httpx.HTTPTransport(local_address="0.0.0.0")) as client:
        return client.request(method, url, headers=headers, content=content, timeout=timeout)


class HttpGetVerifier:
    def check(self, verify: Verify, new_value: str | None = None) -> tuple[str, str | None]:
        if not verify.url:
            return "fail", "verify.url required for http_get"
        headers = _render_headers(verify.headers, new_value)
        body = _render(verify.body, new_value) if verify.body is not None else None
        content = body.encode() if body is not None else None
        target = verify.status_target()
        # PAN-759 followup: a consumer restart (docker compose up -d --force-recreate)
        # immediately precedes this verifier; give the service a bounded window to
        # come back instead of failing the whole rotation on one premature probe.
        attempts, last_err = 6, "no attempts made"
        for attempt in range(1, attempts + 1):
            try:
                r = httpx.request(
                    verify.method,
                    verify.url,
                    headers=headers,
                    content=content,
                    timeout=verify.timeout_sec,
                )
            except httpx.HTTPError as e:
                last_err = f"request error: {e}"
                r = None
            if r is not None and r.status_code == 403 and target != 403:
                try:
                    r4 = _request_ipv4(verify.method, verify.url, headers, content, verify.timeout_sec)
                    if r4.status_code == target:
                        return "ok", None
                    r = r4
                except httpx.HTTPError:
                    pass
            if r is not None and r.status_code == target:
                return "ok", None
            if r is not None:
                last_err = f"got {r.status_code}, expected {target}"
            if attempt < attempts:
                time.sleep(10)
        return "fail", f"{last_err} (after {attempts} attempts over ~{attempts * 10}s)"
