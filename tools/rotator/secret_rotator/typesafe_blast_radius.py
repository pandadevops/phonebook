"""Report-only, opt-in TypeSafe blast-radius review for secret-consumer inventory.

Target 5 of docs/operations/typesafe-judgement-cookbook.md.

Design invariants:
- Report-only: a result is advisory for operator review. Nothing here can
  authorize, trigger, approve, bypass, or mutate a rotation.
- Live when explicitly requested by the report-only CLI; the environment defaults to live for that requested path. Set TYPESAFE_ROTATOR_BLAST_RADIUS=off for deterministic-only maintenance.
- Metadata bounds: only schema-level kinds/counts/presence booleans leave the
  process. Names, vault references, paths, URLs, hosts, notes, dates, and values
  never appear in the payload or telemetry.
- Deterministic blockers are authoritative and evaluated BEFORE any network
  request; when present, no TypeSafe call is made and the outcome is forced to
  `blocked` (or `manual_rollout_required` when the only concern is a manual
  consumer on otherwise trusted inventory).
- Fail closed on missing key, transport errors, malformed JSON, wrong answer
  type, unknown choice, incomplete/invalid probability map, non-finite values,
  invalid range/sum, and low confidence.
- Endpoint is pinned to https://api.typesafe.ai/v1/systemone; the bearer key is
  never sent anywhere else.
- Results expose only a one-way normalized-inventory hash and latency to the
  caller; this module does not write telemetry files or mutate local state.

This module imports nothing from engine.py, providers, consumers, or verifiers.
It touches only read-only Secret metadata passed in by the caller.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib import request

SYSTEMONE_ENDPOINT = "https://api.typesafe.ai/v1/systemone"
MODE_ENV = "TYPESAFE_ROTATOR_BLAST_RADIUS"
API_KEY_ENV = "TYPESAFE_API_KEY"
# The report remains explicitly selected with CLI --typesafe; this environment
# default only makes the already-requested advisory path live.
DEFAULT_MODE = "live"
MODEL = "jev-latest"
TIMEOUT_SECONDS = 3.0
MIN_CONFIDENCE = 0.80
PROBABILITY_SUM_TOLERANCE = 0.001
OUTCOMES = frozenset({
    "safe_to_stage",
    "stage_and_verify",
    "manual_rollout_required",
    "blocked",
})
MAX_KINDS = 32

Requester = Callable[[dict[str, Any], str, float], dict[str, Any]]


@dataclass(frozen=True)
class BlastRadiusResult:
    """Report-only outcome; never an execution authorization."""

    choice: str = "blocked"
    confidence: float = 0.0
    status: str = "fallback"
    blockers: tuple[str, ...] = ()
    input_sha256: str | None = None
    latency_ms: int | None = None


def _kind(value: Any) -> str | None:
    """Return a bounded schema enum-like kind, never a target or reference."""
    kind = getattr(value, "kind", None)
    if not isinstance(kind, str) or not kind or len(kind) > 80:
        return None
    if not all(char.islower() or char.isdigit() or char in "-_" for char in kind):
        return None
    return kind


def _has_source_of_truth(secret: Any) -> bool:
    """Use only Location role/format enum fields; never a location value."""
    locations = getattr(secret, "locations", None)
    if not isinstance(locations, list):
        return False
    return any(
        getattr(location, "role", None) == "source_of_truth"
        and getattr(location, "format", None) in {"rbw", "sops"}
        for location in locations
    )


def build_inventory(secret: Any) -> dict[str, Any]:
    """Build deterministic, bounded, value-free metadata.

    Deliberately excluded: secret name, owner, notes, dates, vault references,
    locations, and every provider/consumer/verifier field except the schema kind.
    """
    provider_kind = _kind(getattr(secret, "provider", None))
    consumers = getattr(secret, "consumers", None)
    consumers = consumers if isinstance(consumers, list) else []
    consumer_kinds = sorted(kind for item in consumers if (kind := _kind(item)))
    verifier_kinds = sorted(
        kind
        for item in consumers
        if (kind := _kind(getattr(item, "verify", None)))
    )
    return {
        "provider_kind": provider_kind or "missing",
        "consumer_count": len(consumer_kinds),
        "consumer_kinds": consumer_kinds[:MAX_KINDS],
        "verifier_count": len(verifier_kinds),
        "verifier_kinds": verifier_kinds[:MAX_KINDS],
        "has_source_of_truth": _has_source_of_truth(secret),
    }


def deterministic_blockers(secret: Any) -> list[str]:
    """Authoritative policy blockers; evaluated before any external request."""
    inventory = build_inventory(secret)
    blockers: list[str] = []
    if inventory["provider_kind"] == "missing":
        blockers.append("missing_provider")
    if not inventory["consumer_count"]:
        blockers.append("no_consumers")
    if "manual" in inventory["consumer_kinds"]:
        blockers.append("manual_consumer")
    if not inventory["verifier_count"]:
        blockers.append("missing_verifier")
    if not inventory["has_source_of_truth"]:
        blockers.append("incomplete_or_untrusted_inventory")
    return blockers


def _blocker_choice(blockers: list[str]) -> str:
    # Manual rollout is valid only when trusted inventory has exactly one
    # deterministic concern. Any incomplete/untrusted inventory fails closed.
    if blockers == ["manual_consumer"]:
        return "manual_rollout_required"
    return "blocked"


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _input_hash(inventory: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(inventory).encode("utf-8")).hexdigest()


def _fallback(
    status: str,
    blockers: list[str] | None = None,
    input_sha256: str | None = None,
    latency_ms: int | None = None,
) -> BlastRadiusResult:
    blockers = blockers or []
    return BlastRadiusResult(
        choice=_blocker_choice(blockers) if blockers else "blocked",
        status=status,
        blockers=tuple(blockers),
        input_sha256=input_sha256,
        latency_ms=latency_ms,
    )


def parse_response(body: Any, blockers: list[str] | None = None) -> BlastRadiusResult:
    """Strictly parse a TypeSafe Choice response; fail closed on every defect."""
    blockers = blockers or []
    if blockers:
        return _fallback("deterministic_blocker", blockers)
    try:
        answer = body["answers"]["blast_radius"]
        if not isinstance(answer, dict) or answer.get("type") != "choice":
            raise ValueError
        choice = answer["choice"]
        confidence = answer["confidence"]
        probabilities = answer["probabilities"]
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            raise ValueError
        confidence = float(confidence)
        if choice not in OUTCOMES or not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
            raise ValueError
        if not isinstance(probabilities, dict) or set(probabilities) != OUTCOMES:
            raise ValueError
        values: list[float] = []
        for outcome in OUTCOMES:
            value = probabilities[outcome]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError
            value = float(value)
            if not math.isfinite(value) or not 0.0 <= value <= 1.0:
                raise ValueError
            values.append(value)
        if not math.isclose(sum(values), 1.0, rel_tol=0.0, abs_tol=PROBABILITY_SUM_TOLERANCE):
            raise ValueError
        if not math.isclose(confidence, float(probabilities[choice]), rel_tol=0.0, abs_tol=PROBABILITY_SUM_TOLERANCE):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        return _fallback("invalid_response")
    if confidence < MIN_CONFIDENCE:
        return _fallback("low_confidence")
    return BlastRadiusResult(choice=choice, confidence=confidence, status="ok")


def _request_http(payload: dict[str, Any], api_key: str, timeout: float) -> dict[str, Any]:
    """POST only to the pinned TypeSafe System One endpoint."""
    req = request.Request(
        SYSTEMONE_ENDPOINT,
        data=_canonical_json(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    with request.urlopen(req, timeout=timeout) as response:  # nosec B310: pinned HTTPS endpoint
        return json.loads(response.read(65536).decode("utf-8"))


def review(secret: Any, requester: Requester | None = None) -> BlastRadiusResult:
    """Request one advisory Choice only when explicitly enabled and unblocked.

    Deterministic blockers short-circuit before any network I/O. Callers may
    inject `requester` for tests; production uses the pinned HTTP transport.
    """
    inventory = build_inventory(secret)
    input_sha256 = _input_hash(inventory)
    blockers = deterministic_blockers(secret)
    if blockers:
        return _fallback("deterministic_blocker", blockers, input_sha256)
    if os.getenv(MODE_ENV, "live").lower() != "live":
        return _fallback("disabled", input_sha256=input_sha256)
    api_key = os.getenv(API_KEY_ENV, "")
    if not api_key:
        return _fallback("missing_api_key", input_sha256=input_sha256)
    payload = {
        "state": {"inventory": inventory},
        "model": MODEL,
        "questions": {
            "blast_radius": {
                "type": "choice",
                "instructions": (
                    "Classify this bounded secret-consumer inventory for report-only operator review. "
                    "This answer cannot authorize or execute a rotation. Choose blocked when evidence is insufficient."
                ),
                "criteria": {
                    "safe_to_stage": "Inventory indicates a low-complexity staged review path with automated verifiers covering consumers.",
                    "stage_and_verify": "Inventory needs a staged rollout with verification before any operator action.",
                    "manual_rollout_required": "Operational complexity requires a supervised manual rollout plan.",
                    "blocked": "Evidence is insufficient or the inventory should not proceed to staging.",
                },
            }
        },
    }
    started = time.monotonic()
    try:
        result = parse_response((requester or _request_http)(payload, api_key, TIMEOUT_SECONDS))
    except Exception:  # transport, timeout, JSON, or service failure — fail closed
        return _fallback("request_error", input_sha256=input_sha256,
                         latency_ms=round((time.monotonic() - started) * 1000))
    result = BlastRadiusResult(
        choice=result.choice,
        confidence=result.confidence,
        status=result.status,
        blockers=result.blockers,
        input_sha256=input_sha256,
        latency_ms=round((time.monotonic() - started) * 1000),
    )
    return result
