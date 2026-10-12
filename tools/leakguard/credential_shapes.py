"""Credential-material shapes — the single definition used by every value-free gate.

Why this module exists
----------------------
`pandaops.safety` allowlists a set of repo paths (the value-free manifest, the
rotator/phonebook source, the prose docs about them) so agents can read and
enrol into the phonebook. Those paths are trusted only while they stay free of
credential material. Two separate gates depend on that, and they MUST agree on
what "credential material" means:

  * tools/rotator/tests/test_manifest_value_free.py
        scans the manifest's string leaves.
  * tools/rotator/tests/test_allowlisted_trees_value_free.py
        scans the contents of every allowlisted tree.

They previously had no shared definition, so a new shape added to one gate was
invisible to the other — a credential could be recognised as a credential by
the manifest gate and sail through the tree gate. One definition, two callers.

PLACEHOLDER-AWARENESS IS LOAD-BEARING — read before editing any regex.

A credential scan that is not placeholder-aware manufactures incidents. On
2026-09-27 a `url-embedded-credential` pattern of `://[^/\\s:@]+:[^/\\s:@]+@`
classified a legitimate templated URL — `postgresql://user:{value}@host/db`,
where the credential slot is a PLACEHOLDER — as an exposed Postgres password.
An incident document was written, a rotation entry was raised, and both had to
be withdrawn. Every pattern below that can match a templated value is therefore
written to reject `{`-delimited placeholders explicitly via a `(?!\\{)` guard.
Before adding a shape, ask: can this legitimately match a template? If yes, it
needs the guard.
"""

from __future__ import annotations

import re

#: ``(label, pattern)`` pairs. Field-agnostic by design: callers run these over
#: every string leaf / every line, so a credential cannot hide in an unexpected
#: field or a comment.
CREDENTIAL_SHAPES: list[tuple[str, re.Pattern[str]]] = [
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("gitlab-pat", re.compile(r"\bglpat-[A-Za-z0-9_\-]{12,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("openai-key", re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("google-oauth", re.compile(r"\b[0-9]+-[A-Za-z0-9_\-]{20,}\.apps\.googleusercontent\.com\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}")),
    ("private-key-pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    # A `value_template` legitimately holds `postgresql://user:{value}@host/db`:
    # the credential slot is a PLACEHOLDER, which is the whole point of the
    # field. `(?!\{)` mirrors the bearer-literal rule below. Without it this
    # pattern fires on the template and reports a credential that does not
    # exist.
    ("url-embedded-credential", re.compile(r"://[^/\s:@]+:(?!\{)[^/\s:@]+@")),
    # `Bearer {{ secret_value }}` is a template and must stay legal; a literal
    # bearer followed by real material is not.
    ("bearer-literal", re.compile(r"\bBearer\s+(?!\{)[A-Za-z0-9._~+/=-]{20,}")),
    ("assigned-secret", re.compile(
        r"(?i)\b(?:password|passwd|secret|api[_-]?key|private[_-]?key)\s*[:=]\s*"
        r"[\"']?(?!\{)[A-Za-z0-9/+_.-]{16,}"
    )),
]

#: Same shapes, compiled for line-oriented scanning. Callers that scan whole
#: files (rather than decoded string leaves) should use these so a hit can be
#: reported with a file and line number.
CREDENTIAL_SHAPES_BY_LINE: list[tuple[str, re.Pattern[str]]] = list(CREDENTIAL_SHAPES)


def find_credential_shapes(text: str) -> list[tuple[str, str]]:
    """Return ``(label, matched_text)`` for every credential shape found in `text`.

    A shape may fire more than once; callers that need one hit per label should
    de-duplicate. Matching text is returned so a human triaging a hit can see
    WHAT matched without the caller having to re-run the regex.
    """
    hits: list[tuple[str, str]] = []
    for label, pattern in CREDENTIAL_SHAPES:
        for match in pattern.finditer(text):
            hits.append((label, match.group(0)))
    return hits


def detect_credential_shape_hits(text: str) -> list[tuple[str, int, int]]:
    """Return value-free ``(label, offset, length)`` hits from the same registry.

    Unlike :func:`find_credential_shapes`, this API never returns matched text.
    Offsets are Python string indices (not UTF-8 byte offsets). Keep this loop
    in lockstep with the raw finder so callers can safely report metadata without
    changing detection semantics or matching a second, broader registry.
    """
    hits: list[tuple[str, int, int]] = []
    for label, pattern in CREDENTIAL_SHAPES:
        for match in pattern.finditer(text):
            hits.append((label, match.start(), match.end() - match.start()))
    return hits
