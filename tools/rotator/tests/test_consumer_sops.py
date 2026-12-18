"""SopsConsumer tests — uses subprocess mocking to avoid sops dependency."""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from secret_rotator.consumers.sops_consumer import SopsConsumer
from secret_rotator.schema import Consumer


@pytest.fixture
def consumer() -> SopsConsumer:
    return SopsConsumer()


def test_dry_run_skips_subprocess(consumer: SopsConsumer, tmp_path: Path):
    target = tmp_path / "secrets" / "x.sops.yaml"
    target.parent.mkdir()
    target.write_text("placeholder")
    c = Consumer(kind="sops", sops_path="secrets/x.sops.yaml", sops_field="X")
    with patch("secret_rotator.consumers.sops_consumer.subprocess.run") as mock_run:
        status, label = consumer.apply(c, "newvalue", dry_run=True, repo_root=tmp_path)
    assert status == "skipped"
    assert label == "secrets/x.sops.yaml#X"
    mock_run.assert_not_called()


def test_apply_invokes_sops_set(consumer: SopsConsumer, tmp_path: Path):
    target = tmp_path / "secrets" / "x.sops.yaml"
    target.parent.mkdir()
    target.write_text("placeholder")
    c = Consumer(kind="sops", sops_path="secrets/x.sops.yaml", sops_field="X")
    with patch("secret_rotator.consumers.sops_consumer.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stderr="")
        status, label = consumer.apply(c, "newvalue", repo_root=tmp_path)
    assert status == "ok"
    args = mock_run.call_args[0][0]
    assert args[0] == "sops"
    assert args[1] == "--set"
    assert '["X"]' in args[2]
    assert json.loads(args[2].split("] ", 1)[1]) == "newvalue"


def test_apply_propagates_sops_failure(consumer: SopsConsumer, tmp_path: Path):
    target = tmp_path / "secrets" / "x.sops.yaml"
    target.parent.mkdir()
    target.write_text("placeholder")
    c = Consumer(kind="sops", sops_path="secrets/x.sops.yaml", sops_field="X")
    with patch("secret_rotator.consumers.sops_consumer.subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(returncode=128, stderr="boom")
        with pytest.raises(RuntimeError, match="sops --set failed"):
            consumer.apply(c, "newvalue", repo_root=tmp_path)


def test_missing_sops_path_rejected(consumer: SopsConsumer, tmp_path: Path):
    c = Consumer(kind="sops", sops_field="X")  # no sops_path
    with pytest.raises(ValueError, match="sops_path"):
        consumer.apply(c, "newvalue", repo_root=tmp_path)


def test_missing_target_file_rejected(consumer: SopsConsumer, tmp_path: Path):
    c = Consumer(kind="sops", sops_path="secrets/missing.sops.yaml", sops_field="X")
    with pytest.raises(FileNotFoundError):
        consumer.apply(c, "newvalue", repo_root=tmp_path)


def test_missing_sops_binary_raises_runtime_error(consumer: SopsConsumer, tmp_path: Path):
    target = tmp_path / "secrets" / "x.sops.yaml"
    target.parent.mkdir()
    target.write_text("placeholder")
    c = Consumer(kind="sops", sops_path="secrets/x.sops.yaml", sops_field="X")
    with patch(
        "secret_rotator.consumers.sops_consumer.subprocess.run",
        side_effect=FileNotFoundError("sops"),
    ):
        with pytest.raises(RuntimeError, match="sops binary not on PATH"):
            consumer.apply(c, "newvalue", repo_root=tmp_path)
