"""Minimal Omada controller API client for the rotator (PAN-901).

urllib only — no httpx/requests (those emit INFO logs carrying URLs/tokens; see
cli.py leak-guard note). Self-signed controller cert → verify=False per-request
(session-level verify is not honored on Omada — see docs/services/omada-controller.md).

Auth flow (docs/services/omada-controller.md §Credentials & API access):
  1. GET /api/info                         → result.omadacId
  2. POST /{cid}/api/v2/login {user,pw}    → result.token (Csrf-Token) + cookie jar
  3. GET  /{cid}/api/v2/users              → result.data[] (match by name → id)
  4. PATCH /{cid}/api/v2/users/{id} {password}

Secret-handling: passwords are passed in memory only, never logged. login() takes
the password as an argument and does not retain it. No value is ever printed.
"""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from http.cookiejar import CookieJar


def _ssl_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class OmadaError(RuntimeError):
    pass


class OmadaClient:
    """Stateful Omada API session (cookie jar + Csrf-Token after login)."""

    def __init__(self, base_url: str, timeout: int = 40) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._cid: str | None = None
        self._csrf: str | None = None
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=_ssl_ctx()),
            urllib.request.HTTPCookieProcessor(CookieJar()),
        )

    def _req(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        if self._csrf:
            headers["Csrf-Token"] = self._csrf
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            # Body may carry an Omada errorCode even on 4xx; surface it.
            try:
                return json.loads(e.read())
            except Exception:
                raise OmadaError(f"{method} {path} → http {e.code}") from e
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise OmadaError(f"{method} {path} → network error: {e}") from e

    def login(self, username: str, password: str) -> None:
        """Authenticate. Raises OmadaError on failure. Password not retained."""
        info = self._req("GET", "/api/info")
        cid = (info.get("result") or {}).get("omadacId")
        if not cid:
            raise OmadaError("GET /api/info returned no omadacId")
        self._cid = cid
        res = self._req("POST", f"/{cid}/api/v2/login", body={"username": username, "password": password})
        if res.get("errorCode") != 0:
            raise OmadaError(f"login errorCode={res.get('errorCode')} msg={res.get('msg')}")
        token = (res.get("result") or {}).get("token")
        if not token:
            raise OmadaError("login returned no Csrf-Token")
        self._csrf = token

    def find_user_id(self, name: str) -> str:
        """Return the controller user id for `name`. Raises if not found."""
        res = self._req("GET", f"/{self._cid}/api/v2/users")
        if res.get("errorCode") != 0:
            raise OmadaError(f"GET /users errorCode={res.get('errorCode')} msg={res.get('msg')}")
        data = (res.get("result") or {}).get("data") or []
        for u in data:
            if isinstance(u, dict) and u.get("name") == name:
                uid = u.get("id")
                if not uid:
                    raise OmadaError(f"user {name!r} has no id field")
                return uid
        raise OmadaError(f"user {name!r} not found in /users (got {len(data)} users)")

    def set_user_password(self, user_id: str, new_password: str) -> None:
        """PATCH the user's password. Raises OmadaError on non-zero errorCode."""
        res = self._req("PATCH", f"/{self._cid}/api/v2/users/{user_id}", body={"password": new_password})
        if res.get("errorCode") != 0:
            raise OmadaError(
                f"PATCH /users/{user_id} errorCode={res.get('errorCode')} msg={res.get('msg')}. "
                f"If errorCode indicates permission denied, Admin role may be unable to modify "
                f"users (Owner-only) — this account cannot be API-rotated with vaulted creds."
            )


def verify_login(base_url: str, username: str, password: str, timeout: int = 40) -> tuple[bool, str | None]:
    """Confirm `password` works for `username`. Returns (ok, error). No value logged."""
    client = OmadaClient(base_url, timeout=timeout)
    try:
        client.login(username, password)
        return True, None
    except OmadaError as e:
        return False, str(e)
