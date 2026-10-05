"""One-time-token rollback/resume invariants at the engine boundary."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from secret_rotator.engine import EngineError, RotationEngine
from secret_rotator.schema import Manifest
from secret_rotator.state import load_state


def _engine(tmp_path: Path) -> RotationEngine:
    log_file = tmp_path / "rotation-events.md"
    log_file.write_text("# log\n\n---\n")
    manifest_path = tmp_path / "secrets-manifest.yaml"
    raw = {
        "schema_version": 1,
        "secrets": [{
            "name": "oci-test",
            "classification": "api",
            "provider": {
                "kind": "saas-oci",
                "admin_key_ref": "env://CURRENT",
                "oci_registry": "iad.ocir.io",
                "oci_verify_image": "iad.ocir.io/ns/repo:main",
            },
            "consumers": [
                {"kind": "vw_entry", "vw_item_name": "oci-test"},
                {
                    "kind": "gitlab-ci-var",
                    "gitlab_project_id": 6,
                    "gitlab_var_key": "OCI_REGISTRY_TOKEN",
                },
                {"kind": "rotation_log", "log_file": str(log_file)},
            ],
        }],
    }
    manifest_path.write_text(yaml.safe_dump(raw))
    manifest = Manifest.model_validate(raw)
    return RotationEngine(manifest, manifest_path, tmp_path / ".state")


class FakeProvider:
    def __init__(self) -> None:
        self.create_count = 0
        self.recover_count = 0
        self.rollback_ids: list[str] = []
        self.revoked_ids: list[str | None] = []

    def identity_probe(self, provider, value):
        return "old-id"

    def create_new_value(self, provider, **kwargs):
        self.create_count += 1
        return "new-value", "new-id"

    def recover_new_value(self, provider, new_key_id):
        self.recover_count += 1
        assert new_key_id == "new-id"
        return "new-value"

    def rollback_new(self, provider, new_key_id):
        self.rollback_ids.append(new_key_id)

    def revoke_old(self, provider, old_key_id):
        self.revoked_ids.append(old_key_id)


class FakeConsumer:
    def __init__(self, kind: str, *, fail_once: bool = False, fail_always: bool = False):
        self.kind = kind
        self.fail_once = fail_once
        self.fail_always = fail_always
        self.calls = 0

    def read_current(self, consumer):
        return "old-value" if self.kind == "vw_entry" else None

    def apply(self, consumer, new_value, dry_run=False):
        self.calls += 1
        if self.fail_always or (self.fail_once and self.calls == 1):
            return "fail", f"{self.kind} injected failure"
        return "ok", self.kind


def test_zero_consumer_success_rolls_back_new_token_and_logs(tmp_path):
    engine = _engine(tmp_path)
    provider = FakeProvider()
    consumers = {
        "vw_entry": FakeConsumer("vw_entry", fail_always=True),
        "gitlab-ci-var": FakeConsumer("gitlab-ci-var"),
        "rotation_log": FakeConsumer("rotation_log"),
    }
    with patch("secret_rotator.engine.get_provider", return_value=provider), patch(
        "secret_rotator.engine.get_consumer", side_effect=lambda kind: consumers[kind]
    ):
        with pytest.raises(EngineError, match="vw_entry consumer reported failure"):
            engine.rotate("oci-test")

    state = load_state(engine.state_dir, "oci-test")
    assert state is not None and state.step == "stuck"
    assert state.new_key_id is None
    assert provider.rollback_ids == ["new-id"]
    assert [r.kind for r in state.consumer_results] == ["vw_entry", "rotation_log"]
    assert state.consumer_results[0].status == "fail"
    assert state.consumer_results[1].status == "ok"


def test_partial_distribution_resumes_without_second_mint(tmp_path):
    engine = _engine(tmp_path)
    provider = FakeProvider()
    consumers = {
        "vw_entry": FakeConsumer("vw_entry"),
        "gitlab-ci-var": FakeConsumer("gitlab-ci-var", fail_once=True),
        "rotation_log": FakeConsumer("rotation_log"),
    }
    with patch("secret_rotator.engine.get_provider", return_value=provider), patch(
        "secret_rotator.engine.get_consumer", side_effect=lambda kind: consumers[kind]
    ), patch.object(engine, "_finalize_post_step_done"):
        with pytest.raises(EngineError, match="gitlab-ci-var consumer reported failure"):
            engine.rotate("oci-test")
        first = load_state(engine.state_dir, "oci-test")
        assert first is not None and first.step == "stuck"
        assert first.new_key_id == "new-id"
        assert provider.rollback_ids == []

        final = engine.rotate("oci-test", resume=True)

    assert final.step == "done"
    assert provider.create_count == 1
    assert provider.recover_count == 1
    assert provider.revoked_ids == ["old-id"]
    assert consumers["rotation_log"].calls == 2
