import pytest
from leakguard.redact import redact, REDACT_PATTERNS


def test_redact_anthropic_key():
    s = "leak: sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    out = redact(s)
    assert "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" not in out
    assert "<REDACTED:" in out


def test_redact_gitlab_pat():
    s = "leak: glpat-AAAAAAAAAAAAAAAAAAAA"
    out = redact(s)
    assert "AAAAAAAAAAAAAAAAAAAA" not in out
    assert "<REDACTED:GITLAB_PAT>" in out


def test_redact_jwt():
    s = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
    out = redact(s)
    assert "<REDACTED:JWT>" in out


def test_redact_hex_blob():
    s = "value: 0123456789abcdef0123456789abcdef01234567"
    out = redact(s)
    assert "<REDACTED:HEX_BLOB>" in out


def test_redact_base64_blob():
    s = "value: AbCdEfGhIjKlMnOpQrStUvWxYz0123456789A++/=="
    out = redact(s)
    assert "<REDACTED:" in out


def test_redact_base64_blob_unpadded():
    s = "value: AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCD end"
    out = redact(s)
    assert "<REDACTED:" in out


def test_redact_preserves_safe_text():
    s = "this is normal log text, no secrets"
    assert redact(s) == s


def test_redact_idempotent():
    s = "leak: sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    once = redact(s)
    twice = redact(once)
    assert once == twice


def test_patterns_exported():
    """D5 hook vendors REDACT_PATTERNS — keep stable API."""
    assert isinstance(REDACT_PATTERNS, (list, tuple))
    assert all(isinstance(p, tuple) and len(p) == 3 for p in REDACT_PATTERNS)


# --- D5-superset coverage (PAN-793) ---
# Each test asserts the label appears AND the secret value is gone.

def test_redact_gitlab_runner_token():
    s = "runner: glrt-AAAAAAAAAAAAAAAAAAAA"
    out = redact(s)
    assert "<REDACTED:GITLAB_RUNNER_TOKEN>" in out
    assert "AAAAAAAAAAAAAAAAAAAA" not in out


def test_redact_telegram_bot_token():
    s = "bot: 1234567890:AAEvtkVQfakeFAKEfakeFAKEfakeFAKEfake"
    out = redact(s)
    assert "<REDACTED:TELEGRAM_BOT_TOKEN>" in out
    assert "AAEvtkVQfakeFAKEfakeFAKEfakeFAKEfake" not in out


def test_redact_slack_token():
    s = "token: xoxb-1234567890-AbCdEfGhIjKlMnOpQrStUv"
    out = redact(s)
    assert "<REDACTED:SLACK_TOKEN>" in out
    assert "AbCdEfGhIjKlMnOpQrStUv" not in out


def test_redact_aws_access_key():
    s = "AccessKey: AKIAIOSFODNN7EXAMPLE done"
    out = redact(s)
    assert "<REDACTED:AWS_ACCESS_KEY_ID>" in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out


def test_redact_google_api_key():
    """PAN-834. Google API keys (PSI, Maps, etc.) are 39 chars: AIza + 35.
    Below the 40-char BASE64_BLOB fallback floor — needs dedicated pattern."""
    synthetic = "AIzaSy" + "X" * 33
    assert len(synthetic) == 39
    s = f"keyString: {synthetic} done"
    out = redact(s)
    assert "<REDACTED:GOOGLE_API_KEY>" in out
    assert synthetic not in out


def test_redact_google_api_key_with_underscores():
    """Google API keys may include _ and - in body."""
    synthetic = "AIzaSy_K-Y" + "Z" * 29
    assert len(synthetic) == 39
    out = redact(f"GOOGLE_PSI_KEY={synthetic}")
    assert "<REDACTED:GOOGLE_API_KEY>" in out
    assert synthetic not in out


def test_redact_postgres_connstr():
    s = "DATABASE_URL=postgres://user:p4ssw0rd@host:5432/db"
    out = redact(s)
    assert "<REDACTED:POSTGRES_CONNSTR>" in out
    assert "p4ssw0rd" not in out


def test_redact_url_hex40_token():
    s = "https://oauth2:0123456789abcdef0123456789abcdef01234567@gitlab.example.com/repo.git"
    out = redact(s)
    assert "<REDACTED:URL_HEX40_TOKEN>" in out
    assert "0123456789abcdef0123456789abcdef01234567" not in out


def test_redact_age_private_key():
    s = "AGE-SECRET-KEY-1ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLM"
    out = redact(s)
    assert "<REDACTED:AGE_PRIVATE_KEY>" in out
    assert "1ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCDEFGHIJKLM" not in out


def test_redact_ssh_private_key_block():
    """BEGIN/END headers redacted by SSH label; body bytes (base64-shaped) caught by BASE64_BLOB."""
    body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB"  # 52-char realistic base64
    s = f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----"
    out = redact(s)
    assert "<REDACTED:SSH_PRIVATE_KEY_BLOCK>" in out
    assert body not in out  # base64 body must be caught by BASE64_BLOB fallback


def test_redact_github_server_token():
    s = "Auth: ghs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    assert "<REDACTED:GITHUB_SERVER_TOKEN>" in redact(s)


def test_redact_github_server_no_match_short():
    s = "Auth: ghs_short"
    assert "<REDACTED:GITHUB_SERVER_TOKEN>" not in redact(s)


def test_redact_env_secret_preserves_key():
    s = "MY_API_TOKEN=abc123xyz"
    out = redact(s)
    assert out.startswith("MY_API_TOKEN=")
    assert "<REDACTED:ENV_SECRET_ASSIGNMENT>" in out
    assert "abc123xyz" not in out


# --- IC sweep 2026-06-27: context-anchored FP carve-outs ---
# Each carve-out MUST pass two assertions: (a) the FP no longer redacts, AND
# (b) the same value shape WITHOUT the anchor STILL fires (no false-negative hole).

_SHA40 = "09e79c384212ff10ba4fc14d929dc584d8fd7c37"          # git merge SHA (40 hex)


def test_git_sha_after_sha_prefix_not_redacted():
    assert redact(f"merge_commit/sha: {_SHA40}") == f"merge_commit/sha: {_SHA40}"
    assert redact(f"sha={_SHA40}") == f"sha={_SHA40}"


def test_bare_hex_without_sha_prefix_still_redacted():
    # No `sha:`/`sha=` anchor → must still fire (false-negative guard).
    out = redact(f"value: {_SHA40}")
    assert "<REDACTED:" in out
    assert _SHA40 not in out


def test_env_http_code_value_not_redacted():
    # `list_api_keys_http=200` — key matches API_KEY, value is an HTTP status int.
    assert redact("list_api_keys_http=200") == "list_api_keys_http=200"


def test_env_short_int_skipped_but_real_secret_still_redacted():
    assert redact("RETRY_TOKEN=42") == "RETRY_TOKEN=42"        # <=4-digit int → FP skip
    out = redact("RETRY_TOKEN=abc123xyzRealSecretValue")        # real value → still fires
    assert "<REDACTED:ENV_SECRET_ASSIGNMENT>" in out
    assert "abc123xyzRealSecretValue" not in out


def test_env_placeholder_value_not_redacted():
    assert redact("TELEGRAM_BOT_TOKEN=<set,len46>") == "TELEGRAM_BOT_TOKEN=<set,len46>"


# --- residual git-SHA FP carve-outs (2026-06-28): `commit <hex>` + reflog ---
# !491 carved `sha:`/`sha=`-prefixed SHAs; these two formats still fired.
# Same invariant: (a) anchored form skips, (b) bare un-anchored hex still fires.

def test_git_sha_after_commit_prefix_not_redacted():
    # `git show` / `git log` header line: `commit <40hex>`
    assert redact(f"commit {_SHA40}") == f"commit {_SHA40}"


def test_git_sha_reflog_pointer_not_redacted():
    # `git reflog --no-abbrev` / `git log -g`: `<40hex> <ref>@{N}: <subject>`.
    # Hex is at line-start (no preceding anchor) — carved by the TRAILING `@{N}:` pointer.
    line = f"{_SHA40} HEAD@{{0}}: rebase (finish): returning to refs/heads/x"
    assert redact(line) == line
    branch = f"{_SHA40} feat/x@{{2}}: commit: msg"
    assert redact(branch) == branch


def test_bare_hex_line_start_still_redacted():
    # `git rev-parse HEAD` / `%H` — bare 40-hex, NO anchor either side.
    # Indistinguishable from a real bare hex secret → MUST still fire (no false-neg hole).
    out = redact(_SHA40)
    assert "<REDACTED:" in out
    assert _SHA40 not in out


def test_git_sha_after_commit_colon_label_not_redacted():
    # Label-style `commit:` form, e.g. the vendored file's own header line.
    assert redact(f"# Source commit:  {_SHA40}") == f"# Source commit:  {_SHA40}"
    assert redact(f"parent commit: {_SHA40}") == f"parent commit: {_SHA40}"


def test_label_set_is_d5_superset():
    """PAN-793 invariant: REDACT_PATTERNS labels MUST cover every D5 hook category.

    D5 reference list — `~/.claude/hooks/bash-token-leak-detect.sh:116-131`.
    Any add to that hook must add here first.
    """
    labels = {label for label, *_ in REDACT_PATTERNS}
    required = {
        "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
        "GITLAB_PAT", "GITLAB_RUNNER_TOKEN", "GITHUB_PAT", "GITHUB_SERVER_TOKEN",
        "RENDER_KEY", "SLACK_TOKEN", "AWS_ACCESS_KEY_ID", "AGE_PRIVATE_KEY",
        "TELEGRAM_BOT_TOKEN", "JWT", "POSTGRES_CONNSTR", "URL_HEX40_TOKEN",
        "SSH_PRIVATE_KEY_BLOCK", "ENV_SECRET_ASSIGNMENT",
    }
    missing = required - labels
    assert not missing, f"D5-superset broken — missing labels: {sorted(missing)}"


#: Canary injected by the `phonebook use` helper-stream tests. If redact ever
#: scrubs THIS string, those tests' absence-assertions become tautological and
#: start passing unconditionally — a secret-leak test that can no longer fail.
#: Lives beside REDACT_PATTERNS so the guard tracks the patterns it protects.
SENTINEL = "FAKE-PHONEBOOK-TEST-VALUE-7263782456"


def test_sentinel_survives_redact():
    """Guard test (P1-2): redact must NOT scrub the sentinel itself."""
    assert redact(SENTINEL) == SENTINEL, (
        f"redact scrubbed SENTINEL — choose a different sentinel string "
        f"and re-check against tools/leakguard/redact.py REDACT_PATTERNS"
    )


def test_openai_pattern_ignores_sk_inside_words():
    # FP 2026-11-27: URL anchor "#ask-for-user-facing-progress-updates" was redacted.
    s = "see docs#ask-for-user-facing-progress-updates and task-runner-configuration-options"
    assert redact(s) == s


def test_openai_pattern_still_catches_bare_key():
    key = "sk-" + "proj" + "A1b2C3d4E5f6G7h8I9j0K1"
    assert "<REDACTED:OPENAI_API_KEY>" in redact("OPENAI=" + key)
    assert "<REDACTED:OPENAI_API_KEY>" in redact('"' + key + '"')
