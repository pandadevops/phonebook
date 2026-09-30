"""Google API Keys API provider with long-running operation handling."""
from __future__ import annotations
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from secret_rotator.schema import Provider
GOOGLE_API_KEYS_BASE = "https://apikeys.googleapis.com/v2"
GOOGLE_CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
DEFAULT_UA = "secret-rotator/0.1 (+infra-manager)"
OPERATION_TIMEOUT_SEC = 90
OPERATION_POLL_SEC = 0.5

def _access_token() -> str:
    try:
        import google.auth
        from google.auth.transport.requests import Request
    except ImportError as exc:
        raise RuntimeError("saas-google-api-key requires the 'google-auth' package") from exc
    credentials, _ = google.auth.default(scopes=[GOOGLE_CLOUD_PLATFORM_SCOPE])
    if not credentials.valid:
        credentials.refresh(Request())
    if not credentials.token:
        raise RuntimeError("Google ADC did not provide an access token")
    return credentials.token

def _http_json(method: str, url: str, token: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {token}", "User-Agent": DEFAULT_UA}
    if data is not None: headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response: payload = response.read().decode()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:300]
        raise RuntimeError(f"Google API Keys API {method} {url} → {exc.code}: {detail}") from None
    if not payload: return {}
    try: result = json.loads(payload)
    except json.JSONDecodeError: raise RuntimeError(f"Google API Keys API {method} {url} returned non-JSON") from None
    if not isinstance(result, dict): raise RuntimeError("Google API Keys API returned a non-object response")
    return result

def _wait_operation(operation: dict, token: str) -> dict:
    name = operation.get("name")
    if not name: raise RuntimeError("Google API Keys API response missing operation name")
    deadline = time.monotonic() + OPERATION_TIMEOUT_SEC
    while True:
        result = _http_json("GET", f"{GOOGLE_API_KEYS_BASE}/{name}", token)
        if result.get("done"):
            if result.get("error"): raise RuntimeError("Google API Keys operation failed")
            return result.get("response") or {}
        if time.monotonic() >= deadline: raise RuntimeError("Google API Keys operation timed out")
        time.sleep(OPERATION_POLL_SEC)

class GoogleApiKeyProvider:
    def _project(self, provider: Provider) -> str:
        project = provider.google_project_id or ""
        if project.startswith("env://"): project = os.environ.get(project[6:], "")
        if not project: raise RuntimeError("saas-google-api-key requires provider.google_project_id (or env://VAR)")
        return project
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        project = self._project(provider)
        label = provider.key_name or "google-api-key"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        key = {"displayName": f"{label}-{stamp}"}
        if provider.google_api_targets: key["restrictions"] = {"apiTargets": [{"service": service} for service in provider.google_api_targets]}
        token = _access_token()
        operation = _http_json("POST", f"{GOOGLE_API_KEYS_BASE}/projects/{project}/locations/global/keys", token, {"key": key})
        created = _wait_operation(operation, token)
        value, resource = created.get("keyString"), created.get("name")
        if not value or not resource: raise RuntimeError("Google API Keys create response missing keyString/name")
        return value, resource
    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        if not old_key_id: return None
        resource = old_key_id if old_key_id.startswith("projects/") else f"projects/{self._project(provider)}/locations/global/keys/{old_key_id}"
        token = _access_token()
        try:
            operation = _http_json("DELETE", f"{GOOGLE_API_KEYS_BASE}/{resource}", token)
            _wait_operation(operation, token)
        except RuntimeError as exc:
            if "404" in str(exc): return None
            raise
        return None
    def identity_probe(self, provider: Provider, current_value: str) -> str | None: return None
