"""Credential-shape gate tests.

The docstring on :mod:`leakguard.credential_shapes` records a real incident:
on 2026-09-27 a non-placeholder-aware `url-embedded-credential` pattern
classified `postgresql://user:{value}@host/db` as an exposed password. An
incident doc was written, a rotation entry was raised, and both were withdrawn.

These tests pin that rule so the same class of change cannot land silently.
"""
from leakguard.credential_shapes import (
    CREDENTIAL_SHAPES,
    CREDENTIAL_SHAPES_BY_LINE,
    detect_credential_shape_hits,
    find_credential_shapes,
)


def _labels(text):
    return {label for label, _ in find_credential_shapes(text)}


class TestPlaceholdersAreNotCredentials:
    """A templated value is not a leaked value. This is the incident, pinned."""

    def test_postgres_connstr_template_is_clean(self):
        template = "postgresql://user:{value}@host/db"
        assert _labels(template) == set(), (
            f"placeholder connstr flagged as a credential: {_labels(template)}"
        )

    def test_bearer_template_is_clean(self):
        assert _labels("Authorization: Bearer {{ secret_value }}") == set()

    def test_assigned_secret_template_is_clean(self):
        for line in (
            "password: {value}",
            "password={value}",
            "api_key: {value}",
            'secret = "{value}"',
        ):
            assert _labels(line) == set(), f"placeholder flagged: {line!r}"


class TestRealMaterialIsCaught:
    """The other half: placeholders excluded must not become a blind spot."""

    def test_literal_postgres_password(self):
        assert "url-embedded-credential" in _labels(
            "postgresql://user:hunter2correcthorse@host/db"
        )

    def test_literal_bearer(self):
        assert "bearer-literal" in _labels(
            "Authorization: Bearer abcdef0123456789ABCDEF0123456789"
        )

    def test_vendor_tokens(self):
        assert "gitlab-pat" in _labels("glpat-abcdefghij0123456789")
        assert "github-token" in _labels("ghp_" + "a" * 36)
        assert "slack-token" in _labels("xoxb-1234567890-abcdefghij")
        assert "openai-key" in _labels("sk-" + "a" * 32)
        assert "anthropic-key" in _labels("sk-ant-" + "a" * 32)

    def test_structured_material(self):
        # Signature segment must be >= 5 chars per the jwt shape; real JWTs are
        # far longer, so a realistic fixture is also the honest one.
        assert "jwt" in _labels(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        )
        assert "private-key-pem" in _labels("-----BEGIN OPENSSH PRIVATE KEY-----")
        assert "aws-access-key" in _labels("AKIAIOSFODNN7EXAMPLE")


class TestContract:
    def test_by_line_mirrors_the_canonical_list(self):
        assert [label for label, _ in CREDENTIAL_SHAPES_BY_LINE] == [
            label for label, *_ in CREDENTIAL_SHAPES
        ]

    def test_repeated_matches_are_all_reported(self):
        hits = find_credential_shapes("glpat-abcdefghij0123456789 glpat-zyxwvutsrq9876543210")
        assert len([h for h in hits if h[0] == "gitlab-pat"]) == 2

    def test_every_shape_compiles(self):
        for label, pattern in CREDENTIAL_SHAPES:
            assert hasattr(pattern, "search"), f"{label} is not a compiled pattern"

    def test_value_free_hits_have_exact_finder_parity_without_values(self):
        sentinel = "glpat-" + "ABCDEFGHIJKLMNOPQRSTUV"
        text = f"prefix {sentinel} suffix {sentinel}"
        raw = find_credential_shapes(text)
        safe = detect_credential_shape_hits(text)
        assert [(label, len(value)) for label, value in raw] == [
            (label, length) for label, _offset, length in safe
        ]
        assert [text[offset:offset + length] for _, offset, length in safe] == [
            value for _, value in raw
        ]
        assert sentinel not in repr(safe)

    def test_value_free_hits_keep_placeholder_exclusion(self):
        assert detect_credential_shape_hits("postgresql://user:{value}@host/db") == []
        assert detect_credential_shape_hits("Bearer {{ secret_value }}") == []

    def test_value_free_offsets_are_python_character_indices(self):
        token = "glpat-" + "ABCDEFGHIJKLMNOPQRSTUV"
        text = "🔐 " + token
        hits = detect_credential_shape_hits(text)
        assert hits == [("gitlab-pat", 2, len(token))]

    def test_value_free_api_preserves_overlapping_shape_matches(self):
        token = "sk-ant-" + "A" * 32
        labels = {label for label, _, _ in detect_credential_shape_hits(token)}
        assert {"openai-key", "anthropic-key"} <= labels

    def test_value_free_api_empty_input(self):
        assert detect_credential_shape_hits("") == []
