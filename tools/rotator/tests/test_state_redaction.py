"""Persisted rotation evidence must not retain credential material."""
from __future__ import annotations

import json

import pytest

from secret_rotator.state import ConsumerResult, State, VerifyResult, save_state


def test_save_state_scrubs_protected_arbitrary_value_everywhere(tmp_path):
    sentinel = "not-a-known-token-shape-7f43d6a1"
    state = State(
        secret_name="example",
        error=f"provider rejected {sentinel}",
        consumer_results=[ConsumerResult(kind="file", target=f"path/{sentinel}", error=sentinel)],
        verify_results=[VerifyResult(kind="http", error=f"response included {sentinel}")],
    )
    state.protect_values([sentinel])

    save_state(tmp_path, state)

    raw = (tmp_path / "example.json").read_text()
    assert sentinel not in raw
    # Live state keeps original diagnostics (persistence-only scrubbing, so
    # callers holding references don't silently diverge); the FILE is clean.
    data = json.loads(raw)
    assert "<REDACTED:ROTATION_VALUE>" in data["error"]
    assert "<REDACTED:ROTATION_VALUE>" in data["consumer_results"][0]["target"]
    assert "<REDACTED:ROTATION_VALUE>" in data["consumer_results"][0]["error"]
    assert "<REDACTED:ROTATION_VALUE>" in data["verify_results"][0]["error"]
    assert "_redaction_values" not in data


def test_save_state_uses_shape_redactor_when_value_not_registered(tmp_path):
    sentinel = "glpat-ABCDEFGHIJKLMNOPQRST"
    state = State(secret_name="example", error=f"upstream rejected {sentinel}")

    save_state(tmp_path, state)

    raw = (tmp_path / "example.json").read_text()
    assert sentinel not in raw
    assert "<REDACTED:GITLAB_PAT>" in raw


def test_save_state_refuses_write_if_redactor_unavailable(tmp_path, monkeypatch):
    import leakguard.redact

    def fail_redact(_text):
        raise RuntimeError("redactor failure")

    monkeypatch.setattr(leakguard.redact, "redact", fail_redact)
    state = State(secret_name="example", error="no sensitive text")

    with pytest.raises(RuntimeError, match="redaction unavailable"):
        save_state(tmp_path, state)

    assert not (tmp_path / "example.json").exists()
    assert not (tmp_path / "example.json.tmp").exists()


def test_redaction_values_are_not_serialized(tmp_path):
    state = State(secret_name="example")
    state.protect_values(["private-value"])
    assert "private-value" not in json.dumps(state.model_dump())


def test_redactor_import_failure_refuses_write(tmp_path, monkeypatch):
    import builtins

    original_import = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name == "leakguard.redact":
            raise ImportError("do not include this detail")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", blocked)
    with pytest.raises(RuntimeError, match="redaction unavailable"):
        save_state(tmp_path, State(secret_name="example"))
    assert not list(tmp_path.glob("*.json*"))
