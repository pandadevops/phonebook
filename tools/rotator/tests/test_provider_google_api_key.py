"""Google API Keys provider tests; all HTTP and ADC calls are mocked."""
import json
from unittest import mock
from secret_rotator.providers.google_api_key import GoogleApiKeyProvider, GOOGLE_API_KEYS_BASE
from secret_rotator.schema import Provider

def response(payload):
    cm = mock.MagicMock()
    cm.__enter__.return_value.read.return_value = json.dumps(payload).encode()
    cm.__exit__.return_value = False
    return cm

def test_create_polls_lro_and_posts_restricted_key(monkeypatch):
    monkeypatch.setenv("GOOGLE_PSI_PROJECT_ID", "psi-project")
    p = Provider(kind="saas-google-api-key", key_name="psi-api-key-vm2", google_project_id="env://GOOGLE_PSI_PROJECT_ID", google_api_targets=["pagespeedonline.googleapis.com"])
    replies = [response({"name": "operations/create-1"}), response({"done": True, "response": {"name": "projects/psi-project/locations/global/keys/key-1", "keyString": "AIza-test-only"}})]
    with mock.patch("secret_rotator.providers.google_api_key._access_token", return_value="oauth-token"), mock.patch("urllib.request.urlopen", side_effect=replies) as call:
        value, key_id = GoogleApiKeyProvider().create_new_value(p)
    assert value == "AIza-test-only"
    assert key_id.endswith("key-1")
    assert call.call_args_list[0].args[0].method == "POST"
    assert call.call_args_list[1].args[0].method == "GET"
    assert json.loads(call.call_args_list[0].args[0].data)["key"]["restrictions"]["apiTargets"] == [{"service": "pagespeedonline.googleapis.com"}]

def test_revoke_polls_delete_operation():
    p = Provider(kind="saas-google-api-key", google_project_id="psi-project")
    replies = [response({"name": "operations/delete-1"}), response({"done": True, "response": {}})]
    with mock.patch("secret_rotator.providers.google_api_key._access_token", return_value="oauth-token"), mock.patch("urllib.request.urlopen", side_effect=replies) as call:
        GoogleApiKeyProvider().revoke_old(p, "projects/psi-project/locations/global/keys/key-1")
    assert call.call_args_list[0].args[0].method == "DELETE"
    assert call.call_args_list[1].args[0].method == "GET"
    assert call.call_args_list[0].args[0].full_url.endswith("/projects/psi-project/locations/global/keys/key-1")
