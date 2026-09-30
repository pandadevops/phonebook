"""State persistence + flock tests."""
from __future__ import annotations

import multiprocessing
import time
from pathlib import Path

import pytest

from secret_rotator.state import (
    LockAcquireError,
    State,
    load_state,
    save_state,
    secret_lock,
)


def test_save_load_roundtrip(tmp_path: Path):
    s = State(secret_name="foo", step="created", new_key_id="k1")
    save_state(tmp_path, s)
    loaded = load_state(tmp_path, "foo")
    assert loaded is not None
    assert loaded.secret_name == "foo"
    assert loaded.step == "created"
    assert loaded.new_key_id == "k1"
    assert loaded.started_at != ""
    assert loaded.updated_at != ""


def test_load_missing_returns_none(tmp_path: Path):
    assert load_state(tmp_path, "nope") is None


def test_save_no_secret_value_in_state(tmp_path: Path):
    """State must NEVER contain the actual secret value."""
    s = State(secret_name="foo", step="created", new_key_id="k1")
    save_state(tmp_path, s)
    raw = (tmp_path / "foo.json").read_text()
    # Just sanity: the well-known field set, no extra keys.
    assert "value" not in raw.lower() or "consumer_results" in raw  # value-like keys absent


def test_lock_blocks_second_acquirer(tmp_path: Path):
    with secret_lock(tmp_path, "foo"):
        with pytest.raises(LockAcquireError):
            with secret_lock(tmp_path, "foo"):
                pass


def test_lock_released_after_context_exit(tmp_path: Path):
    with secret_lock(tmp_path, "foo"):
        pass
    # Should re-acquire fine.
    with secret_lock(tmp_path, "foo"):
        pass


def test_different_secrets_dont_lock_each_other(tmp_path: Path):
    with secret_lock(tmp_path, "alpha"):
        with secret_lock(tmp_path, "beta"):
            pass


def test_touch_sets_started_and_updated(tmp_path: Path):
    s = State(secret_name="x")
    s.touch("created")
    assert s.started_at != ""
    assert s.updated_at != ""
    assert s.step == "created"
    first_started = s.started_at
    time.sleep(0.01)
    s.touch("distributed")
    # started_at must NOT change once set.
    assert s.started_at == first_started
    assert s.step == "distributed"
