"""Focused tests for the report-only TypeSafe blast-radius review (Target 5).

All tests use dependency injection — no live TypeSafe request is ever made.
No rotation, provider, consumer, or verifier code is imported or invoked.
"""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from typing import Any

import pytest

from secret_rotator import typesafe_blast_radius as tbr
from secret_rotator.schema import Consumer, Location, Provider, Verify


# --- fixtures -------------------------------------------------------------

@dataclass
class StubSecret:
    """Minimal stand-in exposing the same read-only metadata shape as Secret."""

    provider: Any
    consumers: list[Any] = field(default_factory=list)
    locations: list[Any] = field(default_factory=list)


def make_secret(
    *,
    provider_kind: str = "generate",
    consumer_kinds: list[str] | None = None,
    verifier_kind: str | None = "http_200",
    locations: list[Location] | None = None,
) -> StubSecret:
    # `consumer_kinds=[]` must mean "no consumers" (explicit empty list), not
    # "not specified" — so resolve None to the default instead of using `or`.
    selected = consumer_kinds if consumer_kinds is not None else ["sops"]
    consumers = []
    for kind in selected:
        verify = Verify(kind=verifier_kind) if verifier_kind else None
        consumers.append(Consumer(kind=kind, sops_path="secrets/x.sops.yaml", sops_field="X", verify=verify))
    return StubSecret(
        provider=Provider(kind=provider_kind),
        consumers=consumers,
        locations=locations if locations is not None else [
            Location(host="mac", format="rbw", role="source_of_truth", vault_item="vault-item-name"),
        ],
    )


VALID_ANSWER = {
    "type": "choice",
    "choice": "stage_and_verify",
    "confidence": 0.93,
    "probabilities": {
        "safe_to_stage": 0.02,
        "stage_and_verify": 0.93,
        "manual_rollout_required": 0.03,
        "blocked": 0.02,
    },
}


def make_body(answer: Any) -> dict[str, Any]:
    return {"answers": {"blast_radius": answer}}


class RecordingRequester:
    """Injected requester: records payload, optionally raises or returns a body."""

    def __init__(self, body: Any = None, exc: Exception | None = None):
        self.calls: list[dict[str, Any]] = []
        self.body = body
        self.exc = exc

    def __call__(self, payload: dict[str, Any], api_key: str, timeout: float) -> dict[str, Any]:
        self.calls.append({"payload": payload, "api_key": api_key, "timeout": timeout})
        if self.exc is not None:
            raise self.exc
        if isinstance(self.body, Exception):
            raise self.body
        return self.body


@pytest.fixture
def live_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(tbr.MODE_ENV, "live")
    monkeypatch.setenv(tbr.API_KEY_ENV, "test-key-not-real")


# --- 1/2. disabled by default, explicit opt-in ----------------------------

def test_explicit_off_disables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(tbr.MODE_ENV, "off")
    req = RecordingRequester(make_body(VALID_ANSWER))
    result = tbr.review(make_secret(), requester=req)
    assert result.status == "disabled"
    assert result.choice == "blocked"
    assert req.calls == []


def test_explicit_opt_in_live(live_env: None) -> None:
    req = RecordingRequester(make_body(VALID_ANSWER))
    result = tbr.review(make_secret(), requester=req)
    assert result.status == "ok"
    assert result.choice == "stage_and_verify"
    assert len(req.calls) == 1
    assert req.calls[0]["api_key"] == "test-key-not-real"


# --- 3/4. metadata bounds and redaction ----------------------------------

def test_inventory_is_bounded_metadata() -> None:
    inventory = tbr.build_inventory(make_secret(consumer_kinds=["sops", "file"]))
    assert inventory == {
        "provider_kind": "generate",
        "consumer_count": 2,
        "consumer_kinds": ["file", "sops"],
        "verifier_count": 2,
        "verifier_kinds": ["http_200", "http_200"],
        "has_source_of_truth": True,
    }


def test_payload_contains_no_names_refs_or_targets(live_env: None) -> None:
    secret = make_secret(consumer_kinds=["sops"])
    req = RecordingRequester(make_body(VALID_ANSWER))
    tbr.review(secret, requester=req)
    serialized = json.dumps(req.calls[0]["payload"])
    for banned in (
        "vault-item-name",          # vault reference
        "secrets/x.sops.yaml",      # path
        "sops_field",
        "owner",
        "notes",
        "last_rotated",
        "name",
    ):
        assert banned not in serialized, f"leaked: {banned}"


def test_payload_state_has_only_inventory_key(live_env: None) -> None:
    req = RecordingRequester(make_body(VALID_ANSWER))
    tbr.review(make_secret(), requester=req)
    payload = req.calls[0]["payload"]
    assert set(payload["state"]) == {"inventory"}
    assert payload["model"] == tbr.MODEL
    question = payload["questions"]["blast_radius"]
    assert question["type"] == "choice"
    assert set(question["criteria"]) == set(tbr.OUTCOMES)


# --- 5–11. response validation matrix ------------------------------------

def test_valid_response(live_env: None) -> None:
    result = tbr.parse_response(make_body(VALID_ANSWER))
    assert result.status == "ok"
    assert result.choice == "stage_and_verify"
    assert result.confidence == pytest.approx(0.93)


def test_low_confidence_falls_back(live_env: None) -> None:
    answer = dict(
        VALID_ANSWER,
        confidence=0.5,
        probabilities={
            "safe_to_stage": 0.2,
            "stage_and_verify": 0.5,
            "manual_rollout_required": 0.2,
            "blocked": 0.1,
        },
    )
    result = tbr.parse_response(make_body(answer))
    assert result.status == "low_confidence"
    assert result.choice == "blocked"


def test_unknown_choice_falls_back() -> None:
    result = tbr.parse_response(make_body(dict(VALID_ANSWER, choice="deploy_everything")))
    assert result.status == "invalid_response"


def test_wrong_answer_type_falls_back() -> None:
    assert tbr.parse_response(make_body(dict(VALID_ANSWER, type="score"))).status == "invalid_response"
    assert tbr.parse_response(make_body("not-a-dict")).status == "invalid_response"
    assert tbr.parse_response({"answers": {}}).status == "invalid_response"
    assert tbr.parse_response(None).status == "invalid_response"


def test_missing_or_incomplete_probability_keys_fall_back() -> None:
    probs = dict(VALID_ANSWER["probabilities"])
    del probs["blocked"]
    assert tbr.parse_response(make_body(dict(VALID_ANSWER, probabilities=probs))).status == "invalid_response"
    extra = dict(VALID_ANSWER["probabilities"], extra_key=0.0)
    assert tbr.parse_response(make_body(dict(VALID_ANSWER, probabilities=extra))).status == "invalid_response"
    assert tbr.parse_response(make_body(dict(VALID_ANSWER, probabilities="all-safe"))).status == "invalid_response"


def test_nan_infinite_and_out_of_range_values_fall_back() -> None:
    for confidence in (float("nan"), float("inf"), -0.1, 1.5, True, "0.9"):
        assert tbr.parse_response(make_body(dict(VALID_ANSWER, confidence=confidence))).status == "invalid_response"
    for bad, value in (("safe_to_stage", float("nan")), ("stage_and_verify", float("inf")),
                       ("manual_rollout_required", -0.2), ("blocked", 2.0), ("safe_to_stage", True)):
        probs = dict(VALID_ANSWER["probabilities"], **{bad: value})
        assert tbr.parse_response(make_body(dict(VALID_ANSWER, probabilities=probs))).status == "invalid_response"


def test_probability_sum_validation() -> None:
    probs = dict(VALID_ANSWER["probabilities"], safe_to_stage=0.5)  # sums to 1.48
    assert tbr.parse_response(make_body(dict(VALID_ANSWER, probabilities=probs))).status == "invalid_response"
    ok = dict(VALID_ANSWER["probabilities"], safe_to_stage=0.02)  # sums to exactly 1.0
    assert tbr.parse_response(make_body(dict(VALID_ANSWER, probabilities=ok))).status == "ok"


def test_probability_sum_outside_tolerance_falls_back() -> None:
    probs = dict(VALID_ANSWER["probabilities"], safe_to_stage=0.011)  # sums to 1.0015 > tolerance
    assert tbr.parse_response(make_body(dict(VALID_ANSWER, probabilities=probs))).status == "invalid_response"


def test_confidence_must_match_selected_probability() -> None:
    probs = dict(VALID_ANSWER["probabilities"], stage_and_verify=0.80, safe_to_stage=0.15)
    assert tbr.parse_response(make_body(dict(VALID_ANSWER, probabilities=probs))).status == "invalid_response"


# --- 12/13. transport + key fallbacks ------------------------------------

def test_timeout_and_network_errors_fail_closed(live_env: None) -> None:
    for exc in (TimeoutError(), OSError("connection refused"), ValueError("malformed json")):
        req = RecordingRequester(exc=exc)
        result = tbr.review(make_secret(), requester=req)
        assert result.status == "request_error"
        assert result.choice == "blocked"


def test_missing_api_key_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(tbr.MODE_ENV, "live")
    monkeypatch.delenv(tbr.API_KEY_ENV, raising=False)
    req = RecordingRequester(make_body(VALID_ANSWER))
    result = tbr.review(make_secret(), requester=req)
    assert result.status == "missing_api_key"
    assert req.calls == []


# --- 14/15. deterministic blockers ---------------------------------------

def test_blocker_catalog() -> None:
    assert tbr.deterministic_blockers(make_secret()) == []
    bad_provider = make_secret()
    bad_provider.provider = "unrecognized-kind"  # type: ignore[assignment]
    assert tbr.deterministic_blockers(bad_provider) == ["missing_provider"]
    assert tbr.deterministic_blockers(make_secret(consumer_kinds=[])) == [
        "no_consumers", "missing_verifier",
    ]
    assert tbr.deterministic_blockers(make_secret(consumer_kinds=["manual"], verifier_kind=None)) == [
        "manual_consumer", "missing_verifier",
    ]
    assert tbr.deterministic_blockers(make_secret(verifier_kind=None)) == ["missing_verifier"]
    assert tbr.deterministic_blockers(make_secret(locations=[])) == ["incomplete_or_untrusted_inventory"]


def test_blockers_override_model_output() -> None:
    body = make_body(VALID_ANSWER)
    for blockers in (
        ["missing_provider"],
        ["no_consumers"],
        ["missing_verifier"],
        ["incomplete_or_untrusted_inventory"],
        ["manual_consumer", "missing_verifier"],
    ):
        result = tbr.parse_response(body, blockers=blockers)
        assert result.status == "deterministic_blocker"
        assert result.choice in {"blocked", "manual_rollout_required"}


def test_manual_consumer_only_forces_manual_rollout() -> None:
    result = tbr.parse_response(make_body(VALID_ANSWER), blockers=["manual_consumer"])
    assert result.choice == "manual_rollout_required"


def test_untrusted_inventory_always_blocks() -> None:
    result = tbr.parse_response(
        make_body(VALID_ANSWER),
        blockers=["manual_consumer", "incomplete_or_untrusted_inventory"],
    )
    assert result.choice == "blocked"


def test_blockers_prevent_the_request(live_env: None) -> None:
    req = RecordingRequester(make_body(VALID_ANSWER))
    result = tbr.review(make_secret(verifier_kind=None), requester=req)
    assert result.status == "deterministic_blocker"
    assert "missing_verifier" in result.blockers
    assert req.calls == []  # no TypeSafe request when blocked


# --- 16/17. no mutation, report-only ------------------------------------

def test_module_never_imports_mutation_surface() -> None:
    import inspect
    source = inspect.getsource(tbr)
    for banned in ("RotationEngine", "rotation_engine", "secret_rotator.engine",
                   "secret_rotator.providers", "secret_rotator.consumers",
                   "secret_rotator.verifiers", "secret_lock", "rotate(", "mint(", "abort("):
        assert banned not in source, f"forbidden reference: {banned}"


def test_review_is_non_mutating(live_env: None) -> None:
    secret = make_secret()
    snapshot = copy.deepcopy(secret)
    req = RecordingRequester(make_body(VALID_ANSWER))
    tbr.review(secret, requester=req)
    assert secret.consumers == snapshot.consumers
    assert secret.locations == snapshot.locations
    assert secret.provider == snapshot.provider


def test_result_is_report_only_data() -> None:
    result = tbr.review(make_secret())
    assert not hasattr(result, "execute")
    assert not callable(result)
    assert isinstance(result, tbr.BlastRadiusResult)


# --- input hash safety ----------------------------------------

def test_input_hash_is_value_free_and_stable() -> None:
    first = tbr.review(make_secret())
    second = tbr.review(make_secret())
    assert first.input_sha256 == second.input_sha256
    assert len(first.input_sha256) == 64
    # structurally different inventory must hash differently
    other = tbr.review(make_secret(consumer_kinds=["sops", "file"]))
    assert other.input_sha256 != first.input_sha256


# --- CLI: audit blast-radius (report-only) ------------------------------

from typer.testing import CliRunner

from secret_rotator.cli import app

cli_runner = CliRunner()


def _write_manifest(tmp_path: Any, secret: dict[str, Any]) -> Any:
    import yaml
    manifest_path = tmp_path / "secrets-manifest.yaml"
    manifest_path.write_text(yaml.safe_dump({"schema_version": 2, "secrets": [secret]}))
    return manifest_path


def _manifest_secret() -> dict[str, Any]:
    return {
        "name": "alpha",
        "owner": "drmejia",
        "classification": "api",
        "provider": {"kind": "generate", "length": 32},
        "consumers": [
            {
                "kind": "sops",
                "sops_path": "secrets/x.sops.yaml",
                "sops_field": "X",
                "verify": {"kind": "http_200", "url": "https://example.com/health"},
            }
        ],
        "locations": [
            {"host": "mac", "format": "rbw", "role": "source_of_truth", "vault_item": "alpha-vault"},
        ],
    }


def test_cli_blast_radius_deterministic_only(tmp_path: Any) -> None:
    manifest_path = _write_manifest(tmp_path, _manifest_secret())
    result = cli_runner.invoke(app, ["audit", "blast-radius", "alpha", "--manifest", str(manifest_path)])
    assert result.exit_code == 0
    assert "no deterministic blockers" in result.output
    assert "deterministic-only" in result.output
    assert "typesafe status" not in result.output  # no TypeSafe request made


def test_cli_blast_radius_unknown_secret(tmp_path: Any) -> None:
    manifest_path = _write_manifest(tmp_path, _manifest_secret())
    result = cli_runner.invoke(app, ["audit", "blast-radius", "nope", "--manifest", str(manifest_path)])
    assert result.exit_code == 1


def test_cli_blast_radius_typesafe_disabled(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    manifest_path = _write_manifest(tmp_path, _manifest_secret())
    monkeypatch.delenv(tbr.MODE_ENV, raising=False)
    result = cli_runner.invoke(
        app, ["audit", "blast-radius", "alpha", "--manifest", str(manifest_path), "--typesafe"],
    )
    assert result.exit_code == 0
    assert "TypeSafe disabled" in result.output


def test_cli_blast_radius_typesafe_missing_key(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    manifest_path = _write_manifest(tmp_path, _manifest_secret())
    monkeypatch.setenv(tbr.MODE_ENV, "live")
    monkeypatch.delenv(tbr.API_KEY_ENV, raising=False)
    result = cli_runner.invoke(
        app, ["audit", "blast-radius", "alpha", "--manifest", str(manifest_path), "--typesafe"],
    )
    assert result.exit_code == 1
    assert "TYPESAFE_API_KEY not set" in result.output


def test_cli_blast_radius_blockers_short_circuit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any,
) -> None:
    # missing verifier → deterministic blocker; --typesafe must NOT hit the network
    secret = _manifest_secret()
    del secret["consumers"][0]["verify"]
    manifest_path = _write_manifest(tmp_path, secret)
    monkeypatch.setenv(tbr.MODE_ENV, "live")
    monkeypatch.setenv(tbr.API_KEY_ENV, "test-key-not-real")
    result = cli_runner.invoke(
        app, ["audit", "blast-radius", "alpha", "--manifest", str(manifest_path), "--typesafe"],
    )
    assert result.exit_code == 1  # blocked advisory
    assert "deterministic blockers" in result.output
    assert "fallback: deterministic_blocker" in result.output  # model never ran; blocker forced blocked
    assert "confidence" not in result.output  # no live confidence was produced


def test_cli_blast_radius_never_mutates(tmp_path: Any) -> None:
    import yaml
    manifest_path = _write_manifest(tmp_path, _manifest_secret())
    before = manifest_path.read_text()
    cli_runner.invoke(app, ["audit", "blast-radius", "alpha", "--manifest", str(manifest_path)])
    assert manifest_path.read_text() == before  # manifest untouched
    assert not (tmp_path / ".state").exists()  # no state dir created


def test_cli_blast_radius_source_has_no_mutation_calls() -> None:
    import inspect

    from secret_rotator import cli
    fn_source = inspect.getsource(cli.cmd_audit_blast_radius)
    for banned in ("RotationEngine", "engine.rotate", ".mint(", ".abort(", "secret_lock", "rotate_due"):
        assert banned not in fn_source, f"CLI blast-radius must not reference {banned}"
