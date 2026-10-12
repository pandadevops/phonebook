"""Scrubbed non-persistence surfaces: rotate-due summaries, regen log, CLI prints.

Reviewer findings B1 (rotate-due JSON/console + regen rotation-log writer) and
B4 (mint failure re-raise) — plus scrub_text() contract and B3 target semantics.

Credential-shaped tokens are assembled at runtime so this test file itself stays
free of literal credential shapes.
"""
from __future__ import annotations

import json
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml
from typer.testing import CliRunner

from secret_rotator.cli import app
from secret_rotator.state import scrub_text

GLPAT = "glpat-" + "ABCDEFGHIJKLMNOPQRST"
SKANT = "sk-ant-api03-" + "A" * 40
OPAQUE = "arbitrary-password-value-7f43d6a1"


def _write_manifest(path: Path, secrets: list[dict]) -> None:
    path.write_text(yaml.safe_dump({"schema_version": 1, "secrets": secrets}))


def _local_secret(name, sops_path, last_rotated, cadence=30):
    s = {
        "name": name,
        "classification": "api",
        "provider": {"kind": "local", "length": 32, "charset": "base64"},
        "consumers": [
            {"kind": "sops", "sops_path": sops_path, "sops_field": "X"},
            {"kind": "rotation_log", "log_file": "rotation-events.md", "log_template": "default"},
        ],
        "rotation": {"cadence_days": cadence, "grace_period_sec": 0},
    }
    if last_rotated is not None:
        s["last_rotated"] = last_rotated.isoformat()
    return s


@pytest.fixture
def tmp_repo(tmp_path):
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "x.sops.yaml").write_text("X: placeholder\n")
    (tmp_path / "rotation-events.md").write_text("# log\n\n---\n")
    return tmp_path


def _runner_invoke(repo, *args):
    runner = CliRunner()
    return runner.invoke(
        app, ["rotate-due", "--manifest", str(repo / "secrets-manifest.yaml"), *args]
    )


def _summary_line(stdout):
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and "rotate_due_summary" in line:
            return json.loads(line)
    raise AssertionError("summary line not found in:\n%s" % stdout)


class TestScrubTextContract:
    def test_shape_redaction(self):
        assert "glpat-" not in scrub_text("failed %s badly" % GLPAT)

    def test_exact_value_redaction(self):
        assert OPAQUE not in scrub_text("oops %s" % OPAQUE, values=[OPAQUE])

    def test_fail_closed_on_unavailable_redactor(self, monkeypatch):
        import leakguard.redact

        def fail(_text):
            raise RuntimeError("redactor exploded with a secret inside")

        monkeypatch.setattr(leakguard.redact, "redact", fail)
        out = scrub_text("message %s tail" % GLPAT)
        assert out == "<redacted: error>"
        assert "glpat-" not in out
        assert "exploded" not in out


class TestRotateDueScrubbing:
    def test_failed_rotation_summary_and_console_are_scrubbed(self, tmp_repo):
        overdue = date.today() - timedelta(days=60)
        _write_manifest(
            tmp_repo / "secrets-manifest.yaml",
            [_local_secret("stale", "secrets/x.sops.yaml", overdue)],
        )
        with patch(
            "secret_rotator.engine.RotationEngine.rotate",
            side_effect=RuntimeError("consumer rejected %s" % GLPAT),
        ):
            res = _runner_invoke(tmp_repo, "--auto")
        assert res.exit_code == 1
        s = _summary_line(res.stdout)
        entry = next(r for r in s["results"] if r["name"] == "stale")
        assert entry["outcome"] == "error"
        rendered = json.dumps(s)
        assert GLPAT not in rendered
        assert "glpat-" not in rendered
        assert GLPAT not in res.stdout

    def test_engine_error_summary_scrubbed(self, tmp_repo):
        overdue = date.today() - timedelta(days=60)
        _write_manifest(
            tmp_repo / "secrets-manifest.yaml",
            [_local_secret("stale", "secrets/x.sops.yaml", overdue)],
        )
        from secret_rotator.engine import EngineError

        with patch(
            "secret_rotator.engine.RotationEngine.rotate",
            side_effect=EngineError("verify failed for sops: %s" % SKANT),
        ):
            res = _runner_invoke(tmp_repo, "--auto")
        assert res.exit_code == 1
        s = _summary_line(res.stdout)
        entry = next(r for r in s["results"] if r["name"] == "stale")
        assert entry["outcome"] == "failed"
        assert SKANT not in json.dumps(s)
        assert "sk-ant-" not in json.dumps(s)


class TestRegenFailureScrubbing:
    def test_regen_failure_log_entry_is_scrubbed(self, tmp_path):
        from secret_rotator import engine as eng_mod

        eng = eng_mod.RotationEngine.__new__(eng_mod.RotationEngine)
        eng.manifest_path = tmp_path / "secrets-manifest.yaml"
        eng.repo_root = tmp_path
        eng.dry_run = False

        calls = []
        log_file = tmp_path / "rotation-events.md"
        log_file.write_text("# log\n\n---\n")

        rotation_log_consumer = MagicMock()
        rotation_log_consumer.kind = "rotation_log"
        rotation_log_consumer.log_file = str(log_file)

        secret = MagicMock()
        secret.name = "my-key"
        secret.consumers = [rotation_log_consumer]

        with patch.object(
            eng_mod.RotationEngine,
            "_update_manifest",
            new=lambda self, s: calls.append("manifest"),
        ), patch.object(
            eng_mod, "_regen_phonebook_safe", side_effect=RuntimeError("regen boom %s" % GLPAT)
        ), patch.object(
            eng_mod.RotationEngine,
            "_commit_credential_docs",
            new=lambda self, s: calls.append("commit"),
        ):
            eng_mod.RotationEngine._finalize_post_step_done(eng, secret)

        assert "commit" in calls
        log_text = log_file.read_text()
        assert "regen_failed: my-key" in log_text
        assert "RuntimeError" in log_text
        assert GLPAT not in log_text
        assert "glpat-" not in log_text
        assert "<redacted: error>" not in log_text


class TestMintFailureScrubbing:
    def test_step_create_wraps_provider_failure(self):
        from secret_rotator import engine as eng_mod
        from secret_rotator.engine import EngineError, RotationEngine

        provider = MagicMock()
        provider.create_new_value.side_effect = RuntimeError("mint exploded %s" % OPAQUE)

        eng = RotationEngine.__new__(RotationEngine)
        eng.repo_root = Path(".")

        secret = MagicMock()
        secret.consumers = []
        secret.provider.kind = "generate"
        secret.name = "my-key"

        state = MagicMock()
        state.old_key_id = "manual-xyz"
        state.protect_values = MagicMock()

        with (
            patch.object(eng_mod, "get_provider", return_value=provider),
            pytest.raises(EngineError) as ei,
        ):
            eng._step_create(secret, state)
        assert OPAQUE not in str(ei.value)
        assert "provider mint failed" in str(ei.value)
        assert "RuntimeError" in str(ei.value)
        state.protect_values.assert_not_called()


class TestTargetSemantics:
    def test_scrubbed_target_preserves_empty_vs_withheld(self):
        from secret_rotator.state import ConsumerResult, State, _safe_evidence

        state = State(
            secret_name="example",
            consumer_results=[
                ConsumerResult(kind="file", target="", error=None),
                ConsumerResult(kind="env", target=GLPAT, error=None),
            ],
        )
        safe = _safe_evidence(state)
        assert safe.consumer_results[0].target == ""
        assert safe.consumer_results[1].target == "<REDACTED:GITLAB_PAT>"
