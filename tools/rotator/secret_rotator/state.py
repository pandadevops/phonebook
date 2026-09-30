"""Rotation state file persistence + flock concurrency guard.

Reference: docs/security/secret-rotator-design.md §6.

State file: tools/rotator/.state/<secret_name>.json
Lock file:  tools/rotator/.state/<secret_name>.lock (flock-based)

Invariant: state files contain NO secret values. Only IDs, step markers,
result enums. Mac FileVault provides at-rest encryption; gitignored.
"""
from __future__ import annotations

import fcntl
import json
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Literal, Optional

from pydantic import BaseModel, Field

Step = Literal[
    "pending",
    "created",
    "distributed",
    "verified",
    "revoked",
    "done",
    "stuck",
    "aborted",
]

FINAL_STEPS: frozenset[Step] = frozenset({"done", "aborted"})


class ConsumerResult(BaseModel):
    kind: str
    target: str = ""
    status: Literal["ok", "fail", "skipped"] = "ok"
    error: Optional[str] = None


class VerifyResult(BaseModel):
    kind: str
    status: Literal["ok", "fail", "skipped"] = "ok"
    at: str = ""
    error: Optional[str] = None


class State(BaseModel):
    schema_version: int = 1
    secret_name: str
    step: Step = "pending"
    started_at: str = ""
    updated_at: str = ""
    new_key_id: Optional[str] = None
    old_key_id: Optional[str] = None
    consumer_results: list[ConsumerResult] = Field(default_factory=list)
    verify_results: list[VerifyResult] = Field(default_factory=list)
    error: Optional[str] = None

    def touch(self, step: Optional[Step] = None) -> None:
        now = datetime.now(timezone.utc).isoformat()
        if not self.started_at:
            self.started_at = now
        self.updated_at = now
        if step is not None:
            self.step = step


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def state_path(state_dir: Path, name: str) -> Path:
    return state_dir / f"{name}.json"


def lock_path(state_dir: Path, name: str) -> Path:
    return state_dir / f"{name}.lock"


def load_state(state_dir: Path, name: str) -> Optional[State]:
    p = state_path(state_dir, name)
    if not p.exists():
        return None
    return State.model_validate(json.loads(p.read_text()))


def save_state(state_dir: Path, state: State) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    p = state_path(state_dir, state.secret_name)
    state.touch()
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state.model_dump(), indent=2, sort_keys=True))
    tmp.replace(p)


@contextmanager
def secret_lock(state_dir: Path, name: str) -> Iterator[None]:
    """flock-based exclusive lock per secret. Non-blocking — fail fast.

    Second invocation while a rotation is in flight gets LockAcquireError.
    """
    state_dir.mkdir(parents=True, exist_ok=True)
    lp = lock_path(state_dir, name)
    fh = open(lp, "w")
    try:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise LockAcquireError(
                f"Another rotation for '{name}' is in flight (lock: {lp}). "
                f"Wait for it to finish or run `secret-rotate audit stuck` to inspect."
            ) from e
        yield
    finally:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


class LockAcquireError(RuntimeError):
    """Raised when a per-secret lock is already held."""
