"""rotation_log consumer tests (PAN-481)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from secret_rotator.consumers.rotation_log import RotationLogConsumer, render_default_block
from secret_rotator.schema import Consumer


def test_render_default_block_contains_key_id():
    block = render_default_block(
        secret_name="pandaops-bot-token",
        provider_kind="saas-telegram",
        key_id="tg-bot-1689428206",
        consumers_attempted=4,
        consumers_ok=4,
        consumers_failed=0,
        verifier_kind="tg_get_me",
        verifier_status="ok",
        actor="d8vee@mac",
    )
    assert "pandaops-bot-token" in block
    assert "tg-bot-1689428206" in block
    assert "4 attempted, 4 ok, 0 failed" in block
    assert "rotated" in block.lower()
    assert "**Status:** rotated" in block


def test_render_default_block_no_key_id():
    block = render_default_block(
        secret_name="x", provider_kind="local", key_id=None,
        consumers_attempted=1, consumers_ok=1, consumers_failed=0,
        verifier_kind=None, verifier_status=None,
    )
    assert "(key_id" not in block
    assert "**Verifier:**" not in block


def test_requires_log_file():
    c = Consumer(kind="rotation_log")
    s, msg = RotationLogConsumer().apply(c, "v")
    assert s == "fail"
    assert "log_file" in msg


def test_unknown_template_rejected(tmp_path):
    p = tmp_path / "log.md"
    p.write_text("# log\n\n---\n")
    c = Consumer(kind="rotation_log", log_file=str(p), log_template="weird")
    s, msg = RotationLogConsumer().apply(c, "v")
    assert s == "fail"
    assert "weird" in msg


def test_dry_run_emits_block(tmp_path, monkeypatch):
    p = tmp_path / "log.md"
    p.write_text("# log\n\n---\n")
    c = Consumer(kind="rotation_log", log_file=str(p))
    monkeypatch.setenv("ROTATOR_LOG_CONTEXT", json.dumps({"secret_name": "abc"}))
    s, label = RotationLogConsumer().apply(c, "v", dry_run=True)
    assert s == "skipped"
    assert "abc" in label
    # nothing written
    assert "abc" not in p.read_text()


def test_writes_block_after_first_separator(tmp_path, monkeypatch):
    p = tmp_path / "log.md"
    p.write_text("# Header\n\nIntro paragraph.\n\n---\n\n## previous entry\n")
    c = Consumer(kind="rotation_log", log_file=str(p))
    ctx = {"secret_name": "my-secret", "provider_kind": "manual",
           "key_id": "k1", "consumers_attempted": 2,
           "consumers_ok": 2, "consumers_failed": 0,
           "verifier_kind": "noop", "verifier_status": "ok",
           "actor": "u@h"}
    monkeypatch.setenv("ROTATOR_LOG_CONTEXT", json.dumps(ctx))
    s, label = RotationLogConsumer().apply(c, "v")
    assert s == "ok"
    out = p.read_text()
    assert "my-secret" in out
    assert "tg-bot" not in out  # provider was manual not telegram
    # block should land after first --- (i.e., before "## previous entry")
    sep_idx = out.find("---")
    new_block_idx = out.find("## " + "2", sep_idx)  # date starts with 2
    prev_block_idx = out.find("## previous entry")
    assert new_block_idx < prev_block_idx
    # secret value never written
    assert "v" * 5 not in out  # paranoid check; "v" alone too short


def test_fail_when_log_missing(tmp_path):
    c = Consumer(kind="rotation_log", log_file=str(tmp_path / "nope.md"))
    s, msg = RotationLogConsumer().apply(c, "v")
    assert s == "fail"
    assert "does not exist" in msg


def test_relative_log_file_resolves_against_repo_root_not_cwd(tmp_path, monkeypatch):
    """PAN-499: a relative consumer.log_file must resolve against ROTATOR_REPO_ROOT,
    not the process cwd. Reproduces the gitlab-runner-pi5-arm64 2026-05-07 failure
    where running from tools/rotator/ looked for tools/rotator/docs/security/...
    """
    repo = tmp_path / "repo"
    (repo / "docs" / "security").mkdir(parents=True)
    log = repo / "docs" / "security" / "rotation-events.md"
    log.write_text("# Rotation events\n\n---\n")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)  # cwd != repo root
    monkeypatch.setenv("ROTATOR_REPO_ROOT", str(repo))
    monkeypatch.setenv("ROTATOR_LOG_CONTEXT", json.dumps({"secret_name": "pan499-x"}))
    c = Consumer(kind="rotation_log", log_file="docs/security/rotation-events.md")
    s, label = RotationLogConsumer().apply(c, "v")
    assert s == "ok", label
    assert "pan499-x rotated" in log.read_text()


def test_absolute_log_file_unaffected_by_repo_root(tmp_path, monkeypatch):
    """Absolute log_file paths must ignore ROTATOR_REPO_ROOT (no double-join)."""
    p = tmp_path / "abs.md"
    p.write_text("# log\n\n---\n")
    monkeypatch.setenv("ROTATOR_REPO_ROOT", str(tmp_path / "unrelated"))
    monkeypatch.setenv("ROTATOR_LOG_CONTEXT", json.dumps({"secret_name": "abs-x"}))
    c = Consumer(kind="rotation_log", log_file=str(p))
    s, label = RotationLogConsumer().apply(c, "v")
    assert s == "ok", label
    assert "abs-x rotated" in p.read_text()


def test_get_consumer_resolves_rotation_log():
    from secret_rotator.consumers import get_consumer
    assert isinstance(get_consumer("rotation_log"), RotationLogConsumer)
