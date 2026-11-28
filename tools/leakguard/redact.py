"""Value-shape redaction patterns. Canonical SoT — D5 leak-detect hook vendors from here.

Pattern ordering invariant: specific prefixes first, broad-fallback patterns
(CF_API_TOKEN, HEX_BLOB, BASE64_BLOB) last. ``redact()`` applies in order, so a
broad-fallback that overshadows a more specific label corrupts the output.

D5-superset commitment (PAN-793): this list MUST cover every pattern in
``~/.claude/hooks/bash-token-leak-detect.sh``. Adding to that hook without
adding here breaks the convergence goal — keep label sets synchronized.

Schema: REDACT_PATTERNS = list[tuple[label, regex, replacer_or_None]]
  - label:    SCREAMING_SNAKE_CASE used in <REDACTED:LABEL> markers
  - regex:    compiled re.Pattern
  - replacer: Optional callable (m: re.Match, label: str) -> str
              None  → default `<REDACTED:LABEL>` substitution
              fn    → custom semantics (e.g. ENV_SECRET key-preserve + FP filter)

Consumers:
  redact(text)       → apply all patterns, return scrubbed text
  detect_hits(text)  → return [(label, offset, length)], values never returned

Replacer FP-filter contract: a replacer that returns the original match
unchanged signals "false positive, do not redact and do not count as a hit".
detect_hits() honors this by suppressing that label's tuple.
"""
from __future__ import annotations

import re
from typing import Callable, Optional


def _env_secret_replacer(m: re.Match, label: str) -> str:
    """ENV_SECRET_ASSIGNMENT replacer: preserve key, redact value, skip FPs.

    Skips (return unchanged = false positive, never counted as a hit):
    - command-substitution values (`$(...)`, `"$(...)"`, `'$(...)'`) — script
      source, not a leaked credential (the 2026-05-03 FP class).
    - short pure-integer values (<=4 digits) — HTTP status codes / counts /
      lengths assigned to *API_KEY/*TOKEN-named vars (e.g. `list_api_keys_http=200`,
      IC sweep 2026-06-27). No real secret is a <=4-digit integer → no false-negative.
    - placeholder/marker values starting with `<` (e.g. `<set,len46>`,
      `<REDACTED:...>`) — our own echo/redaction text. `<` is not a token charset,
      so a real secret never starts with it.
    """
    full = m.group(0)
    val = full.split("=", 1)[-1] if "=" in full else ""
    if val[:2] == "$(" or val[:3] in ('"$(', "'$("):
        return full
    if val.isdigit() and len(val) <= 4:
        return full
    if val[:1] == "<":
        return full
    return f"{m.group(1)}=<REDACTED:{label}>"


def _cf_api_token_replacer(m: re.Match, label: str) -> str:
    """CF_API_TOKEN replacer: reject snake_case identifiers as FP.

    Real CF tokens are base64url (random chars, rarely >2 underscores).
    snake_case memory filenames and Python identifiers have many underscores
    relative to length and fire as FP. >2 underscores = FP signal.
    IC observed: feedback_vendor_dont_name_import_for_hook_runtime (7 underscores).
    """
    if m.group(0).count("_") > 2:
        return m.group(0)
    return f"<REDACTED:{label}>"


# Context-prefix allowlist for the broad HEX/BASE64 fallbacks. These are the ONLY
# carve-outs — they key off the *preceding* text (Docker/journald structural
# prefixes), never off the matched value's own content. Content-based exclusion
# (e.g. "contains >=2 slashes") is FORBIDDEN here: AWS secret-access-keys are
# base64 and routinely contain '/', so a slash-based skip silently drops a real
# secret (false-NEGATIVE). A redaction layer must fail toward over-redaction.
# Matches: `container=`, `process=`, `nid=`, `eid=` (Docker journald IDs),
# `sha256:` / `SHA256:` (image digests), `Boot ` (journalctl `-- Boot <id> --`),
# `sha:` / `sha=` (git commit/merge SHAs, e.g. `merge_commit/sha: <40hex>`,
# `sha=<40hex>` — IC sweep 2026-06-27), `commit ` / `commit: ` (git show/log
# header `commit <40hex>` AND label-style `… commit:  <40hex>`, e.g. the vendored
# file's own `# Source commit:  <40hex>` header — 2026-06-28/29). Trailing
# whitespace tolerated. Every anchor keys off the PRECEDING text only, never the
# matched value — a real secret is not introduced by `sha=`/`commit `, so no
# false-negative hole.
#
# NOT carved out: URL-path-embedded hashes (gravatar `…/avatar/<hex>`, WhatsApp
# CDN `/m1/v/t24/<b64>`). BASE64_BLOB's charset includes `/`, so its match greedily
# swallows the leading `path/` segments — the match then starts before any anchor
# can see it, and shortening the match would require a content-based skip (FORBIDDEN,
# would leak `/`-containing AWS keys). These URL FPs are accepted as the safe trade,
# same as filesystem-path FPs: redacting a public URL hash leaks nothing.
# ALSO not carved: bare line-start SHAs (`git rev-parse HEAD`, `--format=%H`) — no
# structural anchor either side, indistinguishable from a real bare hex secret.
_CONTEXT_PREFIX = re.compile(
    r"(?:container|process|nid|eid)=\s*$"
    r"|\bsha(?:256)?\s*[:=]\s*$"
    r"|\bcommit:?\s+$"
    r"|\bBoot\s+$",
    re.IGNORECASE,
)

# Trailing-context allowlist for the broad HEX/BASE64 fallbacks. Mirror of
# _CONTEXT_PREFIX but keys off the text immediately AFTER the match — for cases
# where the structural marker FOLLOWS the value. Currently one anchor:
#   git reflog pointer ` <ref>@{N}: <subject>` (`git reflog --no-abbrev`,
#   `git log -g`) — the SHA sits at line-start so no preceding anchor exists, but
#   the trailing ` HEAD@{0}:` / ` feat/x@{2}:` pointer is unambiguously git output.
# Same invariant: the matched value is NEVER inspected, only the trailing context —
# a real secret is not followed by ` <ref>@{N}:`, so no false-negative hole.
_CONTEXT_SUFFIX = re.compile(r"^\s+[^\s@]+@\{[^}\n]{1,40}\}:")


def _context_prefix_skip(m: re.Match) -> bool:
    """True iff the match is preceded by a Docker/journald/git structural prefix.

    Looks back up to 16 chars. Content of the match itself is NEVER inspected —
    that is the invariant that keeps this from opening a false-negative hole.
    """
    prefix = m.string[max(0, m.start() - 16):m.start()]
    return bool(_CONTEXT_PREFIX.search(prefix))


def _context_suffix_skip(m: re.Match) -> bool:
    """True iff the match is immediately followed by a git-reflog pointer.

    Looks ahead up to 64 chars (refnames can be long). Content of the match
    itself is NEVER inspected — same false-negative-free invariant as the prefix.
    """
    suffix = m.string[m.end():m.end() + 64]
    return bool(_CONTEXT_SUFFIX.match(suffix))


def _hex_blob_replacer(m: re.Match, label: str) -> str:
    """HEX_BLOB replacer: skip Docker container/network IDs + sha256 digests.

    FP cases (2026-06-07): `container=<64hex>`, `process=<hex>`, `nid=`, `eid=`
    in Docker journald logs; `sha256:<64hex>` image digests; journalctl boot IDs.
    Bare hex with no structural prefix STILL fires (real hex secrets/tokens).
    """
    if _context_prefix_skip(m) or _context_suffix_skip(m):
        return m.group(0)
    return f"<REDACTED:{label}>"


def _base64_blob_replacer(m: re.Match, label: str) -> str:
    """BASE64_BLOB replacer: skip ONLY Docker/journald structurally-prefixed IDs.

    Docker container IDs (pure hex) also match BASE64_BLOB once HEX_BLOB is
    filtered, so apply the same prefix allowlist. NOTE: there is deliberately NO
    content-based skip (no slash-count). AWS secret keys are base64-with-slashes;
    excluding on slash content would silently leak them. Filesystem-path FPs are
    accepted as the safe trade (redacting a path leaks nothing; hiding a key does).
    """
    if _context_prefix_skip(m) or _context_suffix_skip(m):
        return m.group(0)
    return f"<REDACTED:{label}>"


REDACT_PATTERNS: list[tuple[str, re.Pattern, Optional[Callable[[re.Match, str], str]]]] = [
    # --- vendor-prefix tokens (highest specificity) ---
    ("ANTHROPIC_API_KEY",     re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), None),
    ("OPENAI_API_KEY",        re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_-]{20,}"), None),
    ("GITLAB_PAT",            re.compile(r"glpat-[A-Za-z0-9_.-]{20,}"), None),
    ("GITLAB_RUNNER_TOKEN",   re.compile(r"glrt-[A-Za-z0-9_.-]{20,}"), None),
    ("GITHUB_PAT",            re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), None),
    ("GITHUB_SERVER_TOKEN",   re.compile(r"\bghs_[A-Za-z0-9]{30,}"), None),
    ("RENDER_KEY",            re.compile(r"rnd_[A-Za-z0-9]{20,}"), None),
    ("SLACK_TOKEN",           re.compile(r"xox[bpos]-[A-Za-z0-9-]{20,}"), None),
    ("AWS_ACCESS_KEY_ID",     re.compile(r"\bAKIA[0-9A-Z]{16}\b"), None),
    ("GOOGLE_API_KEY",        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), None),
    ("AGE_PRIVATE_KEY",       re.compile(r"AGE-SECRET-KEY-[A-Z0-9]{50,}"), None),

    # --- structured composite tokens ---
    ("TELEGRAM_BOT_TOKEN",    re.compile(r"\b[0-9]{8,11}:[A-Za-z0-9_-]{30,}\b"), None),
    ("JWT",                   re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"), None),
    ("POSTGRES_CONNSTR",      re.compile(r"postgres(?:ql)?://[^:@\s/]+:[^@\s]+@"), None),
    ("URL_HEX40_TOKEN",       re.compile(r"https?://[A-Za-z0-9_.-]+:[a-f0-9]{40}@"), None),
    ("SSH_PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----"), None),
    ("ENV_SECRET_ASSIGNMENT", re.compile(
        r"(?im)^([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|APIKEY|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)=\S+"
    ), _env_secret_replacer),

    # --- broad-fallback last ---
    ("CF_API_TOKEN",          re.compile(r"\b[A-Za-z0-9_-]{40,}_[A-Za-z0-9_-]{4,}\b"), _cf_api_token_replacer),
    ("HEX_BLOB",              re.compile(r"\b[A-Fa-f0-9]{32,}\b"), _hex_blob_replacer),
    ("BASE64_BLOB",           re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])"), _base64_blob_replacer),
]


def redact(text: str) -> str:
    """Apply all redact patterns in order. Idempotent — already-redacted markers are not re-matched."""
    for label, pat, replacer in REDACT_PATTERNS:
        if replacer is None:
            text = pat.sub(f"<REDACTED:{label}>", text)
        else:
            text = pat.sub(lambda m, _l=label, _r=replacer: _r(m, _l), text)
    return text


def detect_hits(text: str) -> list[tuple[str, int, int]]:
    """Return (label, offset, length) for each pattern hit. No values returned.

    Honors replacer FP-filter: if a replacer returns the original match
    unchanged (e.g. ENV_SECRET_ASSIGNMENT script-source FP), that hit is
    suppressed. Caller is responsible for any further dedup (e.g. one-per-label).
    """
    hits: list[tuple[str, int, int]] = []
    for label, pat, replacer in REDACT_PATTERNS:
        for m in pat.finditer(text):
            if replacer is not None and replacer(m, label) == m.group(0):
                continue
            hits.append((label, m.start(), m.end() - m.start()))
    return hits
