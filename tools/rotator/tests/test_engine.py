"""RotationEngine tests — full state-machine flow with mocked subprocess."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from secret_rotator.engine import EngineError, RotationEngine
from secret_rotator.schema import Manifest
from secret_rotator.state import State, load_state, save_state


@pytest.fixture
def tmp_repo(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Build a tmp repo with manifest + sops file + state dir."""
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    sops_file = secrets_dir / "x.sops.yaml"
    sops_file.write_text("X: placeholder\n")

    log_file = tmp_path / "rotation-events.md"
    log_file.write_text("# log\n\n---\n")

    manifest_path = tmp_path / "secrets-manifest.yaml"
    manifest_path.write_text(yaml.safe_dump({
        "schema_version": 1,
        "secrets": [{
            "name": "alpha",
            "classification": "api",
            "provider": {"kind": "local", "length": 32, "charset": "base64"},
            "consumers": [
                {
                    "kind": "sops",
                    "sops_path": "secrets/x.sops.yaml",
                    "sops_field": "X",
                },
                {
                    "kind": "rotation_log",
                    "log_file": str(log_file),
                    "log_template": "default",
                },
            ],
            "rotation": {"cadence_days": 30, "grace_period_sec": 0},
        }],
    }))

    state_dir = tmp_path / ".state"
    return manifest_path, sops_file, state_dir


def _patch_sops_ok():
    return patch(
        "secret_rotator.consumers.sops_consumer.subprocess.run",
        return_value=MagicMock(returncode=0, stderr=""),
    )


def test_rotate_full_flow(tmp_repo):
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    with _patch_sops_ok():
        state = engine.rotate("alpha")

    assert state.step == "done"
    assert state.new_key_id is not None
    assert len(state.consumer_results) == 2
    assert state.consumer_results[0].status == "ok"
    assert state.consumer_results[1].kind == "rotation_log"
    assert state.consumer_results[1].status == "ok"
    assert state.verify_results[0].kind == "noop"
    # Manifest stamped.
    raw = yaml.safe_load(manifest_path.read_text())
    assert raw["secrets"][0]["last_rotated"] is not None
    assert raw["secrets"][0]["last_verified"] is not None


def test_rotate_dry_run_does_not_stamp(tmp_repo):
    """Dry-run must NOT call provider, consumer, or verifier — no side effects.

    Earlier behavior walked the full state machine with consumers in skipped
    mode, which was safe only for local providers; saas-* providers would
    still issue real API calls in create_new_value. New behavior is a pure
    plan emission.
    """
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir, dry_run=True)

    with _patch_sops_ok() as mock_run:
        state = engine.rotate("alpha")

    # Pending = no state file persisted, no steps executed.
    assert state.step == "pending"
    # No consumer or verifier ran.
    assert state.consumer_results == [] or state.consumer_results is None
    mock_run.assert_not_called()
    # Manifest not stamped.
    raw = yaml.safe_load(manifest_path.read_text())
    assert raw["secrets"][0].get("last_rotated") is None
    # State file not created.
    state_files = list(state_dir.glob("*.json"))
    assert state_files == []


def test_rotate_unknown_secret(tmp_repo):
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)
    with pytest.raises(EngineError, match="not in manifest"):
        engine.rotate("nope")


def test_rotate_consumer_failure_marks_stuck(tmp_repo):
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    with patch(
        "secret_rotator.consumers.sops_consumer.subprocess.run",
        return_value=MagicMock(returncode=1, stderr="oops"),
    ):
        with pytest.raises(RuntimeError):
            engine.rotate("alpha")

    state = load_state(state_dir, "alpha")
    assert state is not None
    assert state.step == "stuck"
    assert state.consumer_results[0].status == "fail"


def test_rotate_in_flight_blocks_without_resume(tmp_repo):
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    state_dir.mkdir(parents=True, exist_ok=True)
    save_state(state_dir, State(secret_name="alpha", step="created"))
    with pytest.raises(EngineError, match="in-flight"):
        engine.rotate("alpha")


def test_rotate_done_state_starts_new(tmp_repo):
    """Completed state file shouldn't block fresh rotation."""
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    state_dir.mkdir(parents=True, exist_ok=True)
    save_state(state_dir, State(secret_name="alpha", step="done"))

    with _patch_sops_ok():
        state = engine.rotate("alpha")
    assert state.step == "done"


def test_rotate_chains_prev_new_key_id_as_old_key_id(tmp_repo):
    """PAN-1100: re-rotating a previously-rotated entry must carry forward
    the prior new_key_id as old_key_id so revoke_old has a target.

    Without this, the first rotation's mint stays alive at the provider
    silently (the "half-rotation failure class" — looks green in state file,
    leaves prior credential alive at provider).
    """
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    state_dir.mkdir(parents=True, exist_ok=True)
    # Seed: prior rotation completed with new_key_id="33"
    save_state(state_dir, State(secret_name="alpha", step="done", new_key_id="33"))

    with _patch_sops_ok():
        state = engine.rotate("alpha")
    # Final state: rotation succeeded again, with NEW new_key_id AND
    # old_key_id carried forward from the previous run's new_key_id.
    assert state.step == "done"
    assert state.old_key_id == "33"
    assert state.new_key_id is not None
    assert state.new_key_id != "33"  # generate provider mints fresh value/id


def test_rotate_aborted_state_chains_new_key_id_too(tmp_repo):
    """Aborted state with a partial mint also carries forward as old_key_id.

    Aborted rotations may have minted a value at provider before failing
    distribution — that value is still a credential we want revoked on next
    rotation. Same chain-forward as done state.
    """
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    state_dir.mkdir(parents=True, exist_ok=True)
    save_state(state_dir, State(secret_name="alpha", step="aborted", new_key_id="42"))

    with _patch_sops_ok():
        state = engine.rotate("alpha")
    assert state.step == "done"
    assert state.old_key_id == "42"


def test_rotate_first_mint_has_no_old_key_id(tmp_repo):
    """First rotation (no prior state file) leaves old_key_id None.

    Sanity check that the PAN-1100 fix doesn't accidentally set old_key_id
    for first-mint runs (no prior state to carry from).
    """
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    # No state file pre-seeded.
    with _patch_sops_ok():
        state = engine.rotate("alpha")
    assert state.step == "done"
    assert state.old_key_id is None
    assert state.new_key_id is not None


def test_rotate_done_with_null_new_key_id_chains_none(tmp_repo):
    """Edge case: done state where new_key_id was never set (older state file
    format pre-PAN-477). Chain still works — old_key_id ends up None, not crash."""
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    state_dir.mkdir(parents=True, exist_ok=True)
    save_state(state_dir, State(secret_name="alpha", step="done", new_key_id=None))

    with _patch_sops_ok():
        state = engine.rotate("alpha")
    assert state.step == "done"
    assert state.old_key_id is None  # carried forward as None — no crash, no false target


def test_abort_marks_state_aborted(tmp_repo):
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    state_dir.mkdir(parents=True, exist_ok=True)
    save_state(state_dir, State(secret_name="alpha", step="distributed"))

    prev, state = engine.abort("alpha")
    assert prev == "distributed"
    assert state.step == "aborted"


def test_abort_no_state_raises(tmp_repo):
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)
    with pytest.raises(EngineError, match="no state file"):
        engine.abort("alpha")


def test_state_file_no_secret_value(tmp_repo):
    """Crucial invariant: rotation must not leak the secret value to disk."""
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    captured_value: dict[str, str] = {}

    def capture_apply(self, consumer, new_value, dry_run=False, repo_root=None):
        captured_value["v"] = new_value
        return "ok", "secrets/x.sops.yaml#X"

    with patch(
        "secret_rotator.consumers.sops_consumer.SopsConsumer.apply",
        new=capture_apply,
    ):
        engine.rotate("alpha")

    state_text = (state_dir / "alpha.json").read_text()
    assert captured_value["v"] not in state_text, "secret value leaked into state file!"


# ---- PAN-AFTER: rotation_log fail-closed + always-runs invariants ----

def _manifest_without_rotation_log(tmp_path: Path) -> Path:
    """Build a tmp manifest whose only consumer is sops — missing rotation_log."""
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "x.sops.yaml").write_text("X: placeholder\n")
    manifest_path = tmp_path / "secrets-manifest.yaml"
    manifest_path.write_text(yaml.safe_dump({
        "schema_version": 1,
        "secrets": [{
            "name": "alpha",
            "classification": "api",
            "provider": {"kind": "local", "length": 32, "charset": "base64"},
            "consumers": [{
                "kind": "sops",
                "sops_path": "secrets/x.sops.yaml",
                "sops_field": "X",
            }],
            "rotation": {"cadence_days": 30, "grace_period_sec": 0},
        }],
    }))
    return manifest_path


def test_rotate_fails_loud_when_rotation_log_consumer_missing(tmp_path):
    """Engine MUST refuse to rotate a secret with no rotation_log consumer.

    Silent skip is what let pandaops-infrabot-token rotate 4× in two weeks with
    zero entries in rotation-events.md. fail-closed per feedback_existence_guard_fail_closed.
    """
    manifest_path = _manifest_without_rotation_log(tmp_path)
    state_dir = tmp_path / ".state"
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    with pytest.raises(EngineError, match="missing a rotation_log consumer"):
        engine.rotate("alpha")


def test_rotation_log_consumer_runs_even_when_prior_consumer_fails(tmp_repo):
    """Even when a prior consumer raises, rotation_log MUST still record the attempt.

    Without this, partial / failed rotations leave NO audit trail — the exact
    pattern that masked 3+ infrabot rotations from rotation-events.md.
    """
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    with patch(
        "secret_rotator.consumers.sops_consumer.subprocess.run",
        return_value=MagicMock(returncode=1, stderr="oops"),
    ):
        with pytest.raises(RuntimeError):
            engine.rotate("alpha")

    state = load_state(state_dir, "alpha")
    assert state is not None
    assert state.step == "stuck"
    # consumer_results should contain BOTH the failed sops AND a rotation_log entry,
    # proving the log consumer fired despite the prior failure.
    kinds = [r.kind for r in state.consumer_results]
    assert "sops" in kinds
    assert "rotation_log" in kinds
    sops_result = next(r for r in state.consumer_results if r.kind == "sops")
    log_result = next(r for r in state.consumer_results if r.kind == "rotation_log")
    assert sops_result.status == "fail"
    assert log_result.status == "ok"


def test_rotation_log_consumer_runs_on_clean_success(tmp_repo):
    """Sanity: with all consumers ok, rotation_log still appears in results."""
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    with _patch_sops_ok():
        state = engine.rotate("alpha")

    assert state.step == "done"
    kinds = [r.kind for r in state.consumer_results]
    assert kinds == ["sops", "rotation_log"]
    assert all(r.status == "ok" for r in state.consumer_results)


def test_log_block_counts_reconcile(tmp_repo):
    """attempted should equal ok+fail (excludes rotation_log itself)."""
    manifest_path, _, state_dir = tmp_repo
    m = Manifest.model_validate(yaml.safe_load(manifest_path.read_text()))
    engine = RotationEngine(m, manifest_path, state_dir)

    with _patch_sops_ok():
        state = engine.rotate("alpha")

    log_file = state_dir.parent / "rotation-events.md"
    content = log_file.read_text()
    # Expect "1 attempted, 1 ok, 0 failed" — one non-log consumer (sops).
    assert "1 attempted, 1 ok, 0 failed" in content, content
