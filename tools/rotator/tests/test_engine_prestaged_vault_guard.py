"""Engine guards for vault-prestaged hybrid providers (2026-12-14 incident).

Incident: saas-anthropic-managed's documented capture step pre-stages the NEW
key value into the vault BEFORE rotate. The engine's identity-probe fallback
read the vault's current value and bound old_key_id to the NEW key's id, so
revoke_old disabled the live new key and every consumer 401'd.

Guards under test:
- _step_create skips the probe for providers with probe_vault_is_new_value.
- Post-mint collision guard: old_key_id == new_key_id is resolved via
  resolve_old_key_id() or cleared (revoke becomes a no-op), never revoked.
"""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from secret_rotator.engine import RotationEngine
from secret_rotator.schema import Manifest
from secret_rotator.state import State, load_state, save_state


def _engine(tmp_path: Path) -> RotationEngine:
    log_file = tmp_path / "rotation-events.md"
    log_file.write_text("# log\n\n---\n")
    manifest_path = tmp_path / "secrets-manifest.yaml"
    raw = {
        "schema_version": 1,
        "secrets": [{
            "name": "anthropic-test",
            "classification": "api",
            "provider": {
                "kind": "saas-anthropic-managed",
                "admin_key_ref": "vw://operator-paste-here",
                "revoke_admin_ref": "env://ANTHROPIC_ADMIN_KEY",
                "key_name": "anthropic-api-key",
            },
            "consumers": [
                {"kind": "vw_entry", "vw_item_name": "anthropic-test"},
                {"kind": "rotation_log", "log_file": str(log_file)},
            ],
        }],
    }
    manifest_path.write_text(yaml.safe_dump(raw))
    manifest = Manifest.model_validate(raw)
    return RotationEngine(manifest, manifest_path, tmp_path / ".state")


class FakePrestagedProvider:
    """Vault value is already the NEW value when rotate runs (managed flow)."""

    probe_vault_is_new_value = True

    def __init__(self, *, new_id: str = "apikey_new", resolved_old: str | None = "apikey_old",
                 with_resolver: bool = True):
        self.new_id = new_id
        self.resolved_old = resolved_old
        self.with_resolver = with_resolver
        self.revoked_ids: list[str | None] = []

    def resolve_old_key_id(self, provider, exclude_key_id):
        return self.resolved_old

    def create_new_value(self, provider, **kwargs):
        return "sk-ant-api03-newvalue", self.new_id

    def revoke_old(self, provider, old_key_id):
        self.revoked_ids.append(old_key_id)


class FakeLegacyProvider(FakePrestagedProvider):
    """Same provider shape WITHOUT the probe opt-out or resolver (pre-fix)."""

    probe_vault_is_new_value = False
    with_resolver = False

    def __init__(self, **kw):
        super().__init__(with_resolver=False, **kw)
        self.probed_values: list[str] = []

    def identity_probe(self, provider, value):
        self.probed_values.append(value)
        return "apikey_new"  # vault held the NEW value — the incident

    def resolve_old_key_id(self, provider, exclude_key_id):  # absent pre-fix
        raise AssertionError("legacy provider has no resolver")


class FakeConsumer:
    def __init__(self, kind: str, current: str | None = None):
        self.kind = kind
        self.current = current
        self.read_calls = 0

    def read_current(self, consumer):
        self.read_calls += 1
        return self.current

    def apply(self, consumer, new_value, dry_run=False):
        return "ok", self.kind


def _run(tmp_path: Path, provider, vw_current: str | None = None, seed_state: State | None = None):
    engine = _engine(tmp_path)
    if seed_state is not None:
        save_state(engine.state_dir, seed_state)
    vw = FakeConsumer("vw_entry", current=vw_current)
    rl = FakeConsumer("rotation_log")
    consumers = {"vw_entry": vw, "rotation_log": rl}
    with patch("secret_rotator.engine.get_provider", return_value=provider), patch(
        "secret_rotator.engine.get_consumer", side_effect=lambda kind: consumers[kind]
    ), patch.object(engine, "_finalize_post_step_done"):
        engine.rotate("anthropic-test")
    state = load_state(engine.state_dir, "anthropic-test")
    assert state is not None and state.step == "done"
    return state, vw, provider


def test_probe_skipped_and_true_old_key_resolved(tmp_path):
    """Managed flow: probe must not read the vault; resolver supplies old id."""
    provider = FakePrestagedProvider(new_id="apikey_new", resolved_old="apikey_old")
    # Seed state as if a previous run finished but carried no usable key id —
    # the probe fallback would otherwise fire and hit the prestaged vault.
    state, vw, provider = _run(
        tmp_path, provider, vw_current="sk-ant-api03-newvalue",
        seed_state=State(secret_name="anthropic-test", step="done",
                         started_at="2026-01-01T00:00:00Z"),
    )
    assert vw.read_calls == 0  # probe skipped — vault holds the NEW value
    assert provider.revoked_ids == ["apikey_old"]  # true old key revoked


def test_collision_guard_clears_target_without_resolver(tmp_path):
    """old_key_id == new_key_id with no resolver: revoke target cleared."""
    provider = FakePrestagedProvider(
        new_id="apikey_new", resolved_old=None, with_resolver=True
    )
    state, _, provider = _run(
        tmp_path, provider,
        seed_state=State(secret_name="anthropic-test", step="done",
                         started_at="2026-01-01T00:00:00Z", new_key_id="apikey_new"),
    )
    # PAN-1100 carried forward new_key_id as old_key_id → collided with the
    # adopted id → resolver returned None → target cleared, revoke no-op.
    assert provider.revoked_ids == [None]
    assert state.old_key_id is None
    assert state.new_key_id == "apikey_new"


def test_unfixed_provider_still_protected_by_post_mint_guard(tmp_path):
    """Even a provider that probes the prestaged vault cannot kill the new key.

    Regression fence for the 2026-12-14 incident: the probe binds
    old_key_id = new key id, but the post-mint guard clears the target before
    revoke_old runs.
    """
    provider = FakeLegacyProvider(new_id="apikey_new")
    state, vw, provider = _run(
        tmp_path, provider, vw_current="sk-ant-api03-newvalue",
        seed_state=State(secret_name="anthropic-test", step="done",
                         started_at="2026-01-01T00:00:00Z"),
    )
    assert provider.probed_values == ["sk-ant-api03-newvalue"]  # probe ran (legacy)
    assert provider.revoked_ids == [None]  # new key NOT revoked
    assert state.new_key_id == "apikey_new"


def test_resolver_failure_fails_safe(tmp_path):
    """A raising resolver clears the revoke target instead of revoking blind."""
    provider = FakePrestagedProvider(new_id="apikey_new", resolved_old=None)
    provider.with_resolver = True

    def _boom(provider, exclude_key_id):
        raise RuntimeError("admin api down")

    provider.resolve_old_key_id = _boom
    state, _, _ = _run(
        tmp_path, provider,
        seed_state=State(secret_name="anthropic-test", step="done",
                         started_at="2026-01-01T00:00:00Z", new_key_id="apikey_new"),
    )
    assert state.old_key_id is None
