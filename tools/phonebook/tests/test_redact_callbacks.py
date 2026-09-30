"""ENV_SECRET_ASSIGNMENT callback + detect_hits FP-filter tests (PAN-793 MR-1.5)."""
from phonebook.redact import redact, detect_hits


def test_env_secret_preserves_key():
    s = "MY_API_TOKEN=abc123xyz"
    out = redact(s)
    assert out.startswith("MY_API_TOKEN=")
    assert "<REDACTED:ENV_SECRET_ASSIGNMENT>" in out
    assert "abc123xyz" not in out


def test_env_secret_skips_script_source_paren():
    s = "FOO_TOKEN=$(rbw get foo)"
    assert redact(s) == s


def test_env_secret_skips_script_source_dquote():
    s = 'FOO_TOKEN="$(rbw get foo)"'
    assert redact(s) == s


def test_env_secret_skips_script_source_squote():
    s = "FOO_TOKEN='$(rbw get foo)'"
    assert redact(s) == s


def test_detect_hits_suppresses_env_secret_fp():
    s = "FOO_TOKEN=$(rbw get foo)"
    hits = detect_hits(s)
    labels = {h[0] for h in hits}
    assert "ENV_SECRET_ASSIGNMENT" not in labels


def test_detect_hits_reports_real_env_secret():
    s = "MY_API_TOKEN=abc123xyz"
    hits = detect_hits(s)
    labels = {h[0] for h in hits}
    assert "ENV_SECRET_ASSIGNMENT" in labels


def test_detect_hits_tuple_shape():
    s = "leak: ghs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    hits = detect_hits(s)
    assert all(isinstance(h, tuple) and len(h) == 3 for h in hits)
    assert all(isinstance(h[1], int) and isinstance(h[2], int) for h in hits)
    # GITHUB_SERVER_TOKEN must be in the labels
    assert "GITHUB_SERVER_TOKEN" in {h[0] for h in hits}


def test_detect_hits_no_values_leak():
    """Sanity: detect_hits never returns the matched value itself, only offsets+lengths."""
    s = "MY_API_TOKEN=supersecret123"
    hits = detect_hits(s)
    for h in hits:
        assert "supersecret123" not in str(h), f"value leaked into hit tuple: {h}"


def test_cf_api_token_snake_case_filename_is_fp():
    """PAN-737: snake_case memory filenames must not fire CF_API_TOKEN."""
    s = "feedback_vendor_dont_name_import_for_hook_runtime"
    assert redact(s) == s
    labels = {h[0] for h in detect_hits(s)}
    assert "CF_API_TOKEN" not in labels


def test_cf_api_token_snake_case_python_identifier_is_fp():
    s = "_classifier_blind_to_askuserquestion_memory_entry_path"
    assert redact(s) == s
    labels = {h[0] for h in detect_hits(s)}
    assert "CF_API_TOKEN" not in labels


def test_cf_api_token_real_token_still_redacts():
    """Real CF API token shape (base64url, few underscores) must still redact."""
    s = "abcdef0123456789ABCDEFghijklmnopqrstuvwxyz_AB12"
    out = redact(s)
    assert "<REDACTED:CF_API_TOKEN>" in out
    assert "abcdef0123456789" not in out


def test_cf_api_token_two_underscores_redacts():
    """Boundary: ≤2 underscores still treated as real token."""
    s = "abcdef0123456789ABCDEFghijklmnopq_rstuvwxyzAB_1234"
    out = redact(s)
    assert "<REDACTED:CF_API_TOKEN>" in out


def test_detect_hits_suppresses_cf_token_fp():
    s = "feedback_classifier_blind_to_askuserquestion"
    hits = detect_hits(s)
    labels = {h[0] for h in hits}
    assert "CF_API_TOKEN" not in labels
