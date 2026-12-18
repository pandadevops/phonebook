"""This repo's own docs and non-test source must stay free of credential material.

Why this test exists
--------------------
This monorepo (leakguard / phonebook / rotator) was split out of infra-manager.
The security gate that asserted the tool's own *docs and non-test source* contain
no credential material lived in infra-manager as
`tools/rotator/tests/test_allowlisted_trees_value_free.py`. During the split it
was **parked, not re-homed** — so this repo currently has ZERO value-free
coverage of the files it actually tracks. A real credential pasted into
`docs/operations/` or into rotator source would be git-tracked, agent-readable,
and unguarded: no test here fails. This closes that gap.

It is the portable half of the infra-manager gate. The two halves that have no
portable form were deliberately left in infra-manager:
  * `test_allowlist_anchoring.py` — drives the live `pandaops.safety` plugin
    against infra-manager's git common dir.
  * `test_schema_host_literal_sync.py` — reads infra-manager's `CLAUDE.md`.
The manifest gate (`test_manifest_value_free.py`, next to this file) guards
`secrets-manifest.yaml`, which also still lives in infra-manager; six of its
tests SKIP here for that reason. This file is the *other* property: the repo's
own tracked prose and code.

The shapes come from `leakguard.credential_shapes` — the ONE canonical
definition the whole monorepo shares, so this gate, the manifest gate, and the
redactor cannot drift. A shape added for one gate is honoured by all of them.
We import the canonical module; we do NOT copy the shapes here. A duplicated
copy is precisely the drift that module exists to prevent.

Where this file lives, and why
------------------------------
Lives in `tools/rotator/tests/` (NOT `tools/leakguard/tests/`) for two reasons.
(1) It sits next to its sibling gate `test_manifest_value_free.py`, which shares
the same canonical shapes and the same value-free policy, so the pair reads as
one. (2) It depends on `git ls-files` and on scanning the whole repo, which is
a *rotator-level* concern — the leakguard module is a dependency-free,
vendored, bottom layer whose tests must not reach for the repo's git state.
(Consequence: this job must run where `leakguard` is importable AND git is
available, e.g. the rotator CI job.)

Scope, and what this gate does NOT catch
---------------------------------------
Suppressions are declared PER FILE, so a new credential pasted into an
already-suppressed file is NOT caught here. That is a deliberate trade carried
over verbatim from the original gate: files that must hold credential-shaped
strings (fixtures, detection-regex definitions, format-documenting docstrings)
would need line-level gating to gate their *other* lines, and an annotation that
is not required is an annotation that rots. The teeth of this gate are on the
paths a credential would actually be pasted into by mistake — the prose docs
and the non-test source that is not already justified. Review suppression
additions; do not add them casually, and each must carry a specific reason.

Run: pytest tools/rotator/tests/test_repo_value_free.py
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

# The single canonical definition. Importing (never re-declaring) is the whole
# point of the leakguard module: one definition, every gate.
from leakguard.credential_shapes import CREDENTIAL_SHAPES

REPO_ROOT = Path(__file__).resolve().parents[3]

# Non-test source suffixes scanned for credential material. `.py`, `.sh`,
# `.yml`, `.yaml`, `.toml` are the code/config a credential could be pasted
# into. Binary and asset extensions are absent by construction (we only ever
# reach text files the gate can read as UTF-8).
SOURCE_SUFFIXES = {".py", ".sh", ".yml", ".yaml", ".toml", ".json"}

# Markdown: EVERY tracked `.md` is in scope — `docs/**` plus the repo-root
# README and the per-module READMEs. The per-module READMEs were briefly out of
# scope on the argument that the original gate only scanned "prose docs", but
# they are the single most likely place a credential example gets pasted (they
# document usage, so they show shapes on purpose), and all three are clean. Scope
# that excludes the likeliest paste target is not a trade-off, it is just a hole.

# A file whose credential-shaped hits are ACCEPTED, and WHY. An empty or generic
# reason is a review failure in spirit — keep these specific enough to judge at a
# glance. Suppression is PER FILE (see "Scope" above).
SUPPRESSED: dict[str, str] = {
    # --- the leakguard redactor's OWN detection definitions ---
    # The line is a `re.compile(...)` pattern, i.e. the DETECTION REGEX, not a
    # value. `redact.py` is the source of truth for URL_HEX40_TOKEN; the
    # url-embedded-credential shape matches the character-class literal
    # `://[A-Za-z0-9_.-]+:[a-f0-9]{40}@` that defines how it detects a URL.
    "tools/leakguard/redact.py":
        "source of truth for URL_HEX40_TOKEN: the hit is the DETECTION regex, not a value",

    # --- docstrings / comments documenting the credential-URL format ---
    # `git_credentials.py` module docstring documents the `scheme://user:token@host`
    # line format it parses and writes; `token`/`tok` are FORMAT TOKENS, not material.
    "tools/rotator/secret_rotator/consumers/git_credentials.py":
        "docstring documents the scheme://user:token@host line format; token/tok are format tokens",
    # `schema.py` comment documents the `https://USER:TOKEN@HOST` line format the
    # git_credentials consumer writes; USER/TOKEN are uppercase placeholders.
    "tools/rotator/secret_rotator/schema.py":
        "comment documents the https://USER:TOKEN@HOST line format; USER/TOKEN are uppercase placeholders",

    # --- prose that trips the `word = value` (assigned-secret) shape ---
    # `engine.py:76` binds the name `secret` to `self.manifest.by_name(name)`, a
    # METHOD CALL, not a credential value.
    "tools/rotator/secret_rotator/engine.py":
        "prose: the word `secret` is bound to a by_name() call, not a credential value",
    # `cf_tunnel_creds_json_portainer.py:211` binds the identifier `api_key` to a
    # `resolve_api_key()` call spanning the next line, not a value.
    "tools/rotator/secret_rotator/consumers/cf_tunnel_creds_json_portainer.py":
        "prose: identifier `api_key` followed by a resolve_api_key() call, not a value",

    # --- CI redaction self-check: an INTENTIONAL synthetic positive control ---
    # `.gitlab-ci.yml` pins that the redactor masks a GitLab PAT by asserting
    # `redact('<synthetic PAT>') == '<REDACTED:GITLAB_PAT>'`. The value is the
    # synthetic sequential fixture glpat-ab...23456789, and it is a POSITIVE
    # CONTROL: it exists to prove the redaction path fires. Removing it removes
    # the proof. The value is never real and is never exfiltrated (it is an
    # argument to redact(), asserted only for its <REDACTED:...> output).
    ".gitlab-ci.yml":
        "POSITIVE CONTROL: synthetic PAT passed to redact() to prove masking fires; the value is not real",
}


def _tracked_files() -> set[str]:
    """Every git-tracked path in this repo, repo-relative. An INDEPENDENT oracle.

    git is the authority on what is tracked; the scan has to be held to it. Using
    `git ls-files` (not a filesystem walk) means untracked scratch files are never
    scanned, and a scan whose discovery silently stopped descending would be
    caught by the coverage test that compares against this set.
    """
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files", "-z"],
        capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:  # pragma: no cover - not a git checkout
        pytest.skip(f"git ls-files failed: {proc.stderr.strip()}")
    return {entry for entry in proc.stdout.split("\0") if entry}


def _is_scanable(rel: str) -> bool:
    """True for exactly the in-scope files: docs markdown + non-test source.

    A file is in scope if it is
      * a `.md` under `docs/`, or
      * a non-test source file (`SOURCE_SUFFIXES`) NOT under a `tests/` dir and
        NOT named `test_*`/`conftest_*`.
    """
    parts = rel.split("/")
    name = parts[-1]
    suffix = Path(rel).suffix  # e.g. ".py" — the extension, NOT the basename
    if name.endswith(".md"):
        return True
    if suffix not in SOURCE_SUFFIXES:
        return False
    if "tests" in parts[:-1]:
        return False
    if name.startswith("test_") or name.startswith("conftest_"):
        return False
    return True


def _scan() -> tuple[list[tuple[str, int, str, str]], set[str]]:
    """Scan every in-scope tracked file. Returns (hits, files_actually_read).

    `hits` is a list of `(rel, lineno, label, <len>)` tuples. A file that is not
    readable as UTF-8 is skipped (and therefore absent from `files_actually_read`),
    which is why the coverage test names any tracked-in-scope file the scan never
    read.

    We NEVER echo the matched value: the safety hook redacts tool output, which
    makes a real credential LOOK like a placeholder, and printing the match risks
    leaking one. We record only the match LENGTH.
    """
    hits: list[tuple[str, int, str, str]] = []
    scanned: set[str] = set()
    for rel in sorted(_tracked_files()):
        if not _is_scanable(rel):
            continue
        path = REPO_ROOT / rel
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned.add(rel)
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, pattern in CREDENTIAL_SHAPES:
                match = pattern.search(line)
                if match:
                    hits.append((rel, lineno, label, f"<{len(match.group(0))} chars>"))
    return hits, scanned


def test_scan_reaches_every_in_scope_tracked_file():
    """The scan must reach every tracked in-scope file git knows about.

    A bare "scanned N files" count cannot do this: it can stay plausible while
    discovery quietly stops descending a directory. This compares the scan's
    file set against git's, so any gap is named.
    """
    hits, scanned = _scan()
    del hits
    expected = {rel for rel in _tracked_files() if _is_scanable(rel)}
    missing = sorted(expected - scanned)
    assert not missing, (
        f"{len(missing)} tracked in-scope file(s) were never scanned — a credential "
        "pasted into one of them would be unguarded:\n  " + "\n  ".join(missing[:40])
    )


def test_scope_is_nonvacuous():
    """Guard against a vacuous pass: the scope must actually contain files and shapes.

    Two independent ways this gate could pass on nothing, both closed here:

    1. The repo layout shifts so the file scope empties.
    2. `CREDENTIAL_SHAPES` is emptied or truncated upstream. Nothing else in
       THIS file would notice — every file would scan clean against zero
       patterns, and the gate would report a perfect run. `leakguard`'s own
       suite asserts the label list strictly, so a truncation is not silent
       overall, but a security gate should not depend on a sibling package's
       test to not be vacuous.
    """
    assert len(CREDENTIAL_SHAPES) >= 10, (
        f"only {len(CREDENTIAL_SHAPES)} credential shape(s) loaded — this gate "
        "would pass on everything by construction, not because the tree is clean"
    )
    _hits, scanned = _scan()
    docs = {rel for rel in scanned if rel.endswith(".md")}
    source = scanned - docs
    assert source, "no non-test source files in scope — the scan is vacuous"
    assert docs, "no .md files in scope — the docs scan is vacuous"
    assert len(source) >= 50, f"only {len(source)} non-test source files scanned — coverage collapsed"
    assert len(docs) >= 3, f"only {len(docs)} markdown files scanned — docs coverage collapsed"


def test_repo_carries_no_credential_material():
    """No in-scope, non-suppressed file may carry a credential-shaped value.

    This is the teeth. A hit in a file with no declared suppression is a
    violation and fails the build. If the value is genuinely a placeholder or a
    detection definition, add a SUPPRESSED entry with a specific reason. If it
    is real, treat it as a leak: rotate it, then purge it from git history — do
    NOT add a suppression to silence it.
    """
    hits, _ = _scan()
    violations = [
        f"  {rel}:{lineno}  [{label}] {shown}\n      no suppression declared for this file"
        for rel, lineno, label, shown in hits
        if rel not in SUPPRESSED
    ]
    assert not violations, (
        f"{len(violations)} credential-shaped value(s) in this repo's docs or "
        "non-test source with no justification. If a value is genuinely a "
        "placeholder or a detection definition, add a SUPPRESSED entry that says "
        "so specifically. If it is real, treat it as a leak: rotate it, then "
        "purge it from git history.\n" + "\n".join(violations)
    )


def test_suppressions_are_not_stale():
    """A suppression whose file no longer trips must be deleted, not left rotting.

    Otherwise the list accretes dead entries that nobody re-reads, and it stops
    being evidence that anyone looked at anything.
    """
    hits, _ = _scan()
    still_firing = {rel for rel, _lineno, _label, _shown in hits}
    stale = [
        f"  {rel}\n      {reason[:70]}"
        for rel, reason in SUPPRESSED.items()
        if rel not in still_firing
    ]
    assert not stale, (
        f"{len(stale)} suppression(s) no longer match anything — delete the entry:\n"
        + "\n".join(stale)
    )


def test_every_suppression_has_a_real_reason():
    """A one-word reason is indistinguishable from an unreviewed allow."""
    for rel, reason in SUPPRESSED.items():
        assert len(reason.strip()) >= 30, (
            f"{rel}: suppression reason is too thin to review: {reason!r}"
        )
