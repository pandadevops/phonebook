"""Generator provider — mint a net-new secret via `rbw generate` (PAN-896).

Rationale (corpus-grounded, session 2026-05-29):
  The rotator's `local` provider hand-rolls random material with
  `secrets.token_*`. PAN-896 needs a *net-new mint* path with reproducible,
  manifest-driven recipes. Rather than grow a second hand-rolled charset zoo
  (hex / sk-prefix / uuid / passphrase / ...), this provider delegates
  generation to `rbw generate`, which ships an EFF-wordlist diceware mode and
  charset flags. One generator, not ten.

  Corpus finding: of 35 manifest secrets, the 7 that the rotator actually
  *generates* are all opaque strings (string-compared bearer tokens /
  passwords) — none carry a format constraint rbw can't meet. Every
  format-locked secret (`^sk-`, `^glpat-`, `^ptr_`, ...) is SaaS-issued and
  flows through ManualProvider, not generation. So rbw's flag set is the
  correct primitive for the mint space.

Recipe → `rbw generate` flag mapping:
  random         → (no flag)        full charset incl. symbols
  alphanum       → --no-symbols     letters + digits
  numeric        → --only-numbers   digits only (PINs)
  passphrase     → --diceware       N dictionary words (length = WORD count)
  nonconfusables → --nonconfusables no visually-similar chars (write-down safe)

rbw is used as the CSPRNG only (stdout form: `rbw generate <flags> <len>`).
The value returns to the engine and flows through the normal consumer chain
(vw_entry, file, ssh_env, ...) — so optional distribution + identity binding +
verify all work unchanged. The atomic `rbw generate <len> <NAME>` store form is
deliberately NOT used: it would bypass the consumer chain and its re-run
overwrite semantics are unverified.

Fail-loud guard: if the manifest declares `provider.value_pattern` and the
generated value doesn't match (e.g. a hex pattern that rbw's base62 output
can't satisfy), the mint HARD-ERRORS rather than silently shipping the wrong
format. The operator is told to use ManualProvider / an external hex mint.

Revoke is a no-op: like `local`, the consumer overwrite IS the revoke — no
external system holds the old value.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import uuid

from secret_rotator.schema import Provider

# Recipe → rbw generate flag list.
_RECIPE_FLAGS: dict[str, list[str]] = {
    "random": [],
    "alphanum": ["--no-symbols"],
    "numeric": ["--only-numbers"],
    "passphrase": ["--diceware"],
    "nonconfusables": ["--nonconfusables"],
}

# Sane length floors. Char recipes: ≥16 chars. Passphrase: ≥3 words.
_CHAR_MIN_LEN = 16
_PASSPHRASE_MIN_WORDS = 3


def _rbw_bin() -> str | None:
    """Locate rbw. Honors ROTATOR_VW_BIN override (must be an rbw-compatible CLI)."""
    override = os.environ.get("ROTATOR_VW_BIN")
    if override:
        return override
    return shutil.which("rbw")


def vault_item_state(item: str) -> str:
    """Three-state vault existence probe for the mint idempotency guard.

    Returns 'present' | 'absent' | 'unknown'.

    FAIL-CLOSED contract: 'unknown' means the rbw CLI couldn't be run or
    `rbw list` failed — the caller (mint guard) MUST treat this as a hard stop,
    NEVER as 'absent'. A mint that can't affirmatively confirm absence and
    proceeds anyway overwrites a live secret. That fail-open behaviour caused
    the PAN-896 mint incident (2026-05-29): an absolute-path binary made the
    old probe error out, report False, and overwrite a master key twice.

    Names-only (`rbw list`) — never `rbw get` (which dumps the value to stdout,
    per memory rbw-get-full-dumps-password). Basename-tolerant binary check so
    an absolute path from shutil.which() doesn't mis-select the bw `--pretty`
    flag. Exact-line match to avoid similarly-named-item collisions.
    """
    bin_name = _rbw_bin()
    if bin_name is None:
        return "unknown"
    base = os.path.basename(bin_name)
    cmd = [bin_name, "list"] if base == "rbw" else [bin_name, "list", "--pretty"]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
    except (subprocess.TimeoutExpired, OSError):
        return "unknown"
    if r.returncode != 0:
        return "unknown"
    present = any(line.strip() == item for line in r.stdout.splitlines())
    return "present" if present else "absent"


class GeneratorProvider:
    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        recipe = provider.generate_recipe
        if recipe is None:
            raise RuntimeError(
                "generate provider requires provider.generate_recipe in manifest "
                "(one of: random, alphanum, numeric, passphrase, nonconfusables)."
            )
        if recipe not in _RECIPE_FLAGS:
            raise RuntimeError(
                f"unknown generate_recipe {recipe!r}. "
                f"Valid: {sorted(_RECIPE_FLAGS)}."
            )

        length = provider.length
        if recipe == "passphrase":
            if length < _PASSPHRASE_MIN_WORDS:
                raise RuntimeError(
                    f"passphrase recipe: length is WORD count, must be ≥{_PASSPHRASE_MIN_WORDS}, "
                    f"got {length}. (Note: provider.length defaults to 32 — set it explicitly "
                    f"for passphrase, e.g. 5.)"
                )
        else:
            if length < _CHAR_MIN_LEN:
                raise RuntimeError(
                    f"{recipe} recipe: length must be ≥{_CHAR_MIN_LEN} chars, got {length}."
                )

        rbw = _rbw_bin()
        if rbw is None:
            raise RuntimeError(
                "rbw not on PATH (set ROTATOR_VW_BIN to an rbw-compatible CLI). "
                "generate provider uses `rbw generate` as its CSPRNG."
            )

        # stdout form — no NAME arg, so rbw prints the value and does NOT store
        # it. Storage is the engine's vw_entry consumer's job (proven add/edit
        # path), keeping the consumer chain + verify intact.
        cmd = [rbw, "generate", *_RECIPE_FLAGS[recipe], str(length)]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=30, check=False
            )
        except subprocess.TimeoutExpired as e:
            raise RuntimeError(f"rbw generate timed out: {e}") from e
        if proc.returncode != 0:
            raise RuntimeError(
                f"rbw generate exit {proc.returncode}: {proc.stderr.strip()[:200]}"
            )
        value = proc.stdout.strip()
        if not value:
            raise RuntimeError("rbw generate returned empty value")

        self._validate(value, provider)

        key_id = f"gen-{recipe}-{uuid.uuid4().hex[:8]}"
        return value, key_id

    @staticmethod
    def _validate(value: str, provider: Provider) -> None:
        """Fail-loud format guard. If the manifest declares value_pattern and
        rbw's output can't match it, refuse the mint — never ship wrong format.

        Also enforces min_length floor when the manifest sets one (belt + braces
        over the recipe length, which rbw already honors)."""
        if provider.min_length and len(value) < provider.min_length:
            raise RuntimeError(
                f"generated value rejected: length {len(value)} < required "
                f"{provider.min_length} for {provider.key_name!r}."
            )
        if provider.value_pattern and not re.search(provider.value_pattern, value):
            raise RuntimeError(
                f"generated value does not match required pattern "
                f"{provider.value_pattern!r} for {provider.key_name!r}. "
                f"`rbw generate` cannot produce this format (e.g. literal prefix "
                f"or hex). Use ManualProvider with an external mint, or pick a "
                f"recipe whose output satisfies the pattern."
            )

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        # No external system holds the old value — consumer overwrite IS the
        # revoke (same contract as LocalProvider).
        return None
