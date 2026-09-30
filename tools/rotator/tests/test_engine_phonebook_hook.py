"""Engine calls regen_phonebook between _update_manifest and _commit_credential_docs."""
from unittest.mock import MagicMock
import pytest


def test_regen_called_between_update_and_commit(tmp_path, monkeypatch):
    from secret_rotator import engine as eng_mod

    calls = []

    def fake_update_manifest(self, secret): calls.append("update")
    def fake_regen(manifest_path, repo_root): calls.append("regen")
    def fake_commit(self, secret): calls.append("commit")

    monkeypatch.setattr(eng_mod.RotationEngine, "_update_manifest", fake_update_manifest)
    monkeypatch.setattr(eng_mod, "_regen_phonebook_safe", fake_regen)
    monkeypatch.setattr(eng_mod.RotationEngine, "_commit_credential_docs", fake_commit)

    # Bypass __init__ — _finalize_post_step_done only uses self for the patched methods.
    eng = eng_mod.RotationEngine.__new__(eng_mod.RotationEngine)
    eng.manifest_path = tmp_path / "secrets-manifest.yaml"
    eng.repo_root = tmp_path
    eng._finalize_post_step_done(MagicMock(name="secret"))

    assert calls == ["update", "regen", "commit"]


def test_regen_failure_does_not_block_commit(tmp_path, monkeypatch, caplog):
    """regen exception logged, commit still proceeds (rotation state stays 'done')."""
    from secret_rotator import engine as eng_mod

    calls = []

    def fake_update_manifest(self, secret): calls.append("update")
    def fake_regen(manifest_path, repo_root):
        calls.append("regen-start")
        raise RuntimeError("regen boom")
    def fake_commit(self, secret): calls.append("commit")

    monkeypatch.setattr(eng_mod.RotationEngine, "_update_manifest", fake_update_manifest)
    monkeypatch.setattr(eng_mod, "_regen_phonebook_safe", fake_regen)
    monkeypatch.setattr(eng_mod.RotationEngine, "_commit_credential_docs", fake_commit)

    eng = eng_mod.RotationEngine.__new__(eng_mod.RotationEngine)
    eng.manifest_path = tmp_path / "secrets-manifest.yaml"
    eng.repo_root = tmp_path
    secret = MagicMock(name="secret")
    secret.consumers = []  # no rotation_log consumer for this test
    with caplog.at_level("ERROR"):
        eng._finalize_post_step_done(secret)

    assert "regen-start" in calls
    assert "commit" in calls
    assert any("regen" in r.message.lower() for r in caplog.records)


def test_regen_failure_appends_to_rotation_log(tmp_path, monkeypatch, caplog):
    """When regen raises and the secret has a rotation_log consumer, the failure
    line is appended to the consumer's log_file. Commit still proceeds."""
    from secret_rotator import engine as eng_mod

    log_file = tmp_path / "rotation-events.md"
    log_file.write_text("# rotation events\n")

    calls = []

    def fake_update_manifest(self, secret): calls.append("update")
    def fake_regen(manifest_path, repo_root):
        calls.append("regen-start")
        raise RuntimeError("regen boom")
    def fake_commit(self, secret): calls.append("commit")

    monkeypatch.setattr(eng_mod.RotationEngine, "_update_manifest", fake_update_manifest)
    monkeypatch.setattr(eng_mod, "_regen_phonebook_safe", fake_regen)
    monkeypatch.setattr(eng_mod.RotationEngine, "_commit_credential_docs", fake_commit)

    # Build a real-ish engine instance via __new__ (no __init__) — matches existing test pattern
    eng = eng_mod.RotationEngine.__new__(eng_mod.RotationEngine)
    eng.manifest_path = tmp_path / "secrets-manifest.yaml"
    eng.repo_root = tmp_path

    # Mock secret with a rotation_log consumer
    rotation_log_consumer = MagicMock()
    rotation_log_consumer.kind = "rotation_log"
    rotation_log_consumer.log_file = str(log_file)
    secret = MagicMock(name="secret")
    secret.name = "my-key"
    secret.consumers = [rotation_log_consumer]

    with caplog.at_level("ERROR"):
        eng_mod.RotationEngine._finalize_post_step_done(eng, secret)

    # Commit still ran
    assert "commit" in calls
    # rotation_log got the append
    log_text = log_file.read_text()
    assert "regen_failed: my-key" in log_text
    assert "RuntimeError" in log_text
    assert "regen boom" in log_text
