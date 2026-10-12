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
from typing import Any, Iterable, Iterator, Literal, Optional

from pydantic import BaseModel, Field, PrivateAttr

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

    # Memory-only: never part of model_dump() or the resumable state schema.
    _redaction_values: set[str] = PrivateAttr(default_factory=set)

    def protect_values(self, values: Iterable[str]) -> None:
        self._redaction_values.update(value for value in values if value)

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


def _safe_evidence(state: State) -> State:
    """Scrub plugin-controlled evidence before *any* persistence, including tmp.

    Exact values cover arbitrary passwords; leakguard covers value shapes from
    provider errors (including failures before a new value was returned). IDs and
    step markers are deliberately preserved for resume/revoke semantics.
    """
    try:
        from leakguard.redact import redact

        def scrub(text: Optional[str]) -> Optional[str]:
            if text is None:
                return None
            for value in sorted(state._redaction_values, key=len, reverse=True):
                text = text.replace(value, "<REDACTED:ROTATION_VALUE>")
            result = redact(text)
            if not isinstance(result, str):
                raise TypeError("invalid redaction result")
            return result

        safe = state.model_copy(deep=True)
        safe.error = scrub(state.error)
        for result in safe.consumer_results:
            result.error = scrub(result.error)
            # Keep "no target" distinct from "target withheld by redaction":
            # only replace when scrubbing actually returned text; a None target
            # still normalizes to "" to respect the declared schema type.
            scrubbed_target = scrub(result.target)
            if scrubbed_target:
                result.target = scrubbed_target
            elif result.target is None:
                result.target = ""
        for result in safe.verify_results:
            result.error = scrub(result.error)
        return safe
    except Exception:
        # Never include the import/redactor exception: it may contain evidence.
        raise RuntimeError("state persistence refused: redaction unavailable") from None


def scrub_text(text: str, values: Optional[Iterable[str]] = None) -> str:
    """Redact credential evidence for console/log/JSON surfaces outside save_state().

    Fail-closed by design: when leakguard is unavailable the caller receives only
    the exception class name — the raw message never reaches a durability
    boundary (launchd/cron logs, rotation log, chat transcripts).
    """
    if values:
        for value in sorted((v for v in values if v), key=len, reverse=True):
            text = text.replace(value, "<REDACTED:ROTATION_VALUE>")
    try:
        from leakguard.redact import redact

        result = redact(text)
        if not isinstance(result, str):
            raise TypeError("invalid redaction result")
        return result
    except Exception:
        return "<redacted: error>"


def save_state(state_dir: Path, state: State) -> None:
    # Persist the scrubbed copy only. The live State keeps its original
    # diagnostics so callers still holding references (e.g. distribute-step
    # result lists) don't silently diverge mid-step. touch() runs first so the
    # persisted copy carries the same timestamps as the live object.
    state.touch()
    safe = _safe_evidence(state)
    state_dir.mkdir(parents=True, exist_ok=True)
    p = state_path(state_dir, state.secret_name)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(safe.model_dump(), indent=2, sort_keys=True))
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
