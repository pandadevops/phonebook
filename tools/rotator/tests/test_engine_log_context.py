"""Engine ROTATOR_LOG_CONTEXT wiring tests (PAN-490)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
import yaml

from secret_rotator.engine import RotationEngine
from secret_rotator.state import State


def _make_engine(tmp_path: Path) -> tuple[RotationEngine, Path]:
    from secret_rotator.schema import Manifest
    log_md = tmp_path / "log.md"
    log_md.write_text("# log\n\n---\n")
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "x.sops.yaml").write_text("X: placeholder\n")
    manifest_path = tmp_path / "secrets-manifest.yaml"
    raw = {
        "schema_version": 1,
        "secrets": [{
            "name": "alpha",
            "classification": "api",
            "provider": {"kind": "local", "length": 32, "charset": "base64"},
            "consumers": [
                {"kind": "sops", "sops_path": "secrets/x.sops.yaml", "sops_field": "X"},
                {"kind": "rotation_log", "log_file": str(log_md)},
            ],
            "rotation": {"cadence_days": 30, "grace_period_sec": 0},
        }],
    }
    manifest_path.write_text(yaml.safe_dump(raw))
    manifest = Manifest.model_validate(raw)
    state_dir = tmp_path / ".state"
    state_dir.mkdir()
    return RotationEngine(manifest=manifest, manifest_path=manifest_path, state_dir=state_dir, dry_run=True), log_md


def test_set_log_context_populates_env(tmp_path):
    engine, _ = _make_engine(tmp_path)
    secret = engine.manifest.secrets[0]
    state = State(secret_name="alpha", step="created", new_key_id="local-abc123")
    prior = engine._set_log_context(secret, state, results_so_far=[])
    raw = os.environ.get("ROTATOR_LOG_CONTEXT")
    try:
        assert raw is not None
        ctx = json.loads(raw)
        assert ctx["secret_name"] == "alpha"
        assert ctx["provider_kind"] == "local"
        assert ctx["key_id"] == "local-abc123"
        # attempted counts the NON-LOG consumers fed via results_so_far —
        # rotation_log itself is the consumer rendering the block, so it is
        # not counted. With results_so_far=[], attempted=0. PAN-AFTER.
        assert ctx["consumers_attempted"] == 0
        assert ctx["consumers_ok"] == 0
        assert ctx["consumers_failed"] == 0
        assert "@" in ctx["actor"]
    finally:
        engine._clear_log_context(prior)
    assert "ROTATOR_LOG_CONTEXT" not in os.environ


def test_set_log_context_exports_repo_root(tmp_path):
    """PAN-499: engine must export ROTATOR_REPO_ROOT = manifest dir so the
    rotation_log consumer resolves a relative log_file regardless of cwd."""
    engine, _ = _make_engine(tmp_path)
    secret = engine.manifest.secrets[0]
    state = State(secret_name="alpha", step="created", new_key_id="k")
    os.environ.pop("ROTATOR_REPO_ROOT", None)
    prior = engine._set_log_context(secret, state, results_so_far=[])
    try:
        assert os.environ.get("ROTATOR_REPO_ROOT") == str(tmp_path)
    finally:
        engine._clear_log_context(prior)
    assert "ROTATOR_REPO_ROOT" not in os.environ


def test_clear_restores_prior_value(tmp_path, monkeypatch):
    engine, _ = _make_engine(tmp_path)
    secret = engine.manifest.secrets[0]
    state = State(secret_name="alpha", step="created", new_key_id="k")
    monkeypatch.setenv("ROTATOR_LOG_CONTEXT", '{"old":"value"}')
    prior = engine._set_log_context(secret, state, results_so_far=[])
    assert os.environ["ROTATOR_LOG_CONTEXT"] != '{"old":"value"}'
    engine._clear_log_context(prior)
    assert os.environ["ROTATOR_LOG_CONTEXT"] == '{"old":"value"}'


def test_clear_pops_when_no_prior(tmp_path):
    engine, _ = _make_engine(tmp_path)
    secret = engine.manifest.secrets[0]
    state = State(secret_name="alpha", step="created", new_key_id="k")
    os.environ.pop("ROTATOR_LOG_CONTEXT", None)
    prior = engine._set_log_context(secret, state, results_so_far=[])
    assert "ROTATOR_LOG_CONTEXT" in os.environ
    engine._clear_log_context(prior)
    assert "ROTATOR_LOG_CONTEXT" not in os.environ


def test_dry_run_block_uses_real_secret_name(tmp_path):
    """End-to-end: dry_run distribute → rotation_log writes block with real
    secret_name (not "(unknown)")."""
    engine, log_md = _make_engine(tmp_path)
    secret = engine.manifest.secrets[0]
    state = State(secret_name="alpha", step="created", new_key_id="local-xyz")

    # Manually invoke distribute to exercise log-context wiring.
    engine._step_distribute(secret, state, "fakevalue")

    # rotation_log apply was a dry-run, so it returned skipped + the
    # would-be-block as the target_label rather than writing the file.
    rl_result = next(r for r in state.consumer_results if r.kind == "rotation_log")
    assert rl_result.status == "skipped"
    assert "alpha" in rl_result.target
    assert "local-xyz" in rl_result.target
    assert "(unknown)" not in rl_result.target


def test_real_run_writes_real_block(tmp_path, monkeypatch):
    """Same as above but real (non-dry) run → block lands in log file."""
    engine, log_md = _make_engine(tmp_path)
    engine.dry_run = False
    secret = engine.manifest.secrets[0]
    state = State(secret_name="alpha", step="created", new_key_id="local-real")

    # Patch sops consumer to skip actual sops write
    from secret_rotator.consumers.sops_consumer import SopsConsumer
    monkeypatch.setattr(
        SopsConsumer,
        "apply",
        lambda self, c, v, dry_run=False, repo_root=None: ("ok", "sops-mock"),
    )

    engine._step_distribute(secret, state, "fakevalue")

    content = log_md.read_text()
    assert "alpha" in content
    assert "local-real" in content
    assert "(unknown)" not in content
    # secret value never written
    assert "fakevalue" not in content
