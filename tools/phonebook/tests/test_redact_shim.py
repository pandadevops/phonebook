"""The shim must stay a shim.

`phonebook.redact` re-exports `leakguard.redact` so the rotator's existing
`from phonebook.redact import redact` keeps working across the move. The failure
mode this file exists to catch is the shim quietly becoming a second copy: two
editable definitions of the redaction rules, in a repo whose whole argument is
that copies drift.
"""
import phonebook.redact as shim
# The `leakguard.redact` MODULE. `from leakguard import redact` would bind to the
# same-named function inside the package and break the `.detect_hits` lookups.
import leakguard.redact as leakguard_redact


def test_shim_objects_are_identical_not_merely_equal():
    assert shim.redact is leakguard_redact.redact
    assert shim.detect_hits is leakguard_redact.detect_hits
    assert shim.REDACT_PATTERNS is leakguard_redact.REDACT_PATTERNS


def test_shim_reexports_every_public_name():
    for name in ("redact", "detect_hits", "REDACT_PATTERNS"):
        assert hasattr(shim, name), f"shim dropped {name}"
        assert name in shim.__all__


def test_shim_behaviour_matches_for_a_known_hit():
    probe = "token is glpat-abcdefghij0123456789"
    assert shim.redact(probe) == leakguard_redact.redact(probe)
    assert shim.detect_hits(probe) == leakguard_redact.detect_hits(probe)
    assert "<REDACTED:GITLAB_PAT>" in shim.redact(probe), "fixture stopped matching"


def test_shim_file_holds_no_pattern_definitions():
    """A copy would carry its own regexes. A re-export carries none.

    Parsed rather than grepped so a reformatted file cannot dodge the check.
    """
    import ast
    import pathlib

    source = pathlib.Path(shim.__file__).read_text()
    tree = ast.parse(source)

    regex_literals = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and any(tok in node.value for tok in (r"\b", r"(?i)", r"\d", "[A-Z", "[a-z"))
    ]
    assert not regex_literals, (
        "phonebook/redact.py appears to define its own patterns — it must "
        f"re-export leakguard's, not restate them. Found: {regex_literals}"
    )
