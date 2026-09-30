"""The manifest is the value-free policy INDEX — assert it stays that way.

Why this test exists
--------------------
`pandaops.safety` (the OpenCode plugin) decides by *filename* — the old
`SECRET_PATTERNS` regex `(?:credentials|secrets?)`. That name heuristic also
matched `secrets-manifest.yaml`, which is not secret material: it is the
authoritative, value-free index of where each secret lives (`vw://`, `sops://`,
`env:`, `keychain:`, `n8n:`). Blocking it meant no agent could read or enrol an
entry — which is the entire point of the phonebook/rotator system.

Measured 2026-09-27 from ~/.local/state/opencode/safety/events.jsonl:
20 blocks on the manifest, most recent 2026-09-27T22:14Z.

NOTE ON THE SECOND LAYER. `opencode.json` also carries a V1-shaped
`permission.read`/`permission.edit` `"*secrets*": "deny"`, and an earlier
analysis assumed it blocked independently. It does not. Verified by probe on
v2.0.18: a path matching `*secrets*` and another matching `*credentials*`, both
inside the plugin's allowlist, read successfully; the same `credentials` match
outside the allowlist was blocked instantly. The whole `permission` block is a
V1 shape that v2 ignores (the served schema still lists it, so it validates —
it just never fires). The plugin is the ONLY live layer. Do not "fix" a
blockage by editing opencode.json alone; that would look like it worked and
change nothing.

The policy was therefore narrowed in the plugin to permit the manifest. THIS
TEST IS THE REASON THAT IS SAFE. If a real credential is ever pasted into the
index, these tests fail and the policy must be re-tightened — do not weaken the
test.

Structure mirrors the actual threat model:
  1. keys   — an unknown key is the paste vector (the pydantic schema silently
              drops unmodelled keys, so nothing else would notice);
  2. shapes — no value may match a known credential shape;
  3. schema — the manifest instantiates the authoritative model (lesson 192:
              `phonebook coverage misses=0` is NOT proof of instantiation);
  4. shape  — every entry names a provider and a consumer.

Run: pytest tools/rotator/tests/test_manifest_value_free.py
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST = REPO_ROOT / "secrets-manifest.yaml"

# Keys the live manifest uses that the pydantic schema does NOT model. They are
# accepted-and-ignored today (verified 2026-09-27). They are redundant
# duplicates of modelled consumer-level fields, so they are not a leak — but
# any NEW unmodelled key is a paste vector, so this list is an explicit gate.
# To add one: confirm the value is a pointer, not material, then append here.
KNOWN_UNMODELLED_KEYS = frozenset(
    {
        "provider.vw_item_name",  # x12 — redundant with consumers[].vw_item_name
        "provider.vw_field",  # x12 — redundant with consumers[].vw_field
        "provider.saas_name",  # x10 — documentation only
        "provider.instructions_url",  # x1  — documentation only
        "consumer.verify.via_ssh",  # x1  — dropped from the verify step
        "consumer.verify.tls_verify",  # x1  — dropped from the verify step
    }
)

# Credential material shapes are defined ONCE, in the package, so this gate and
# the allowlisted-tree gate cannot drift apart — a shape added for one must be
# honoured by the other. See secret_rotator/credential_shapes.py, including the
# placeholder-awareness rules that keep templated values from reading as leaks.
#
# Re-exported under the original name so the existing assertions below (and any
# other importer) keep working unchanged.
from secret_rotator.credential_shapes import CREDENTIAL_SHAPES  # noqa: E402

SECTIONS = {
    "": "Manifest",
    "provider": "Provider",
    "rotation": "Rotation",
    "secret": "Secret",
    "consumer": "Consumer",
    "location": "Location",
    "verify": "Verify",
}


def _load() -> dict:
    if not MANIFEST.exists():  # pragma: no cover
        pytest.skip(f"manifest not present at {MANIFEST}")
    return yaml.safe_load(MANIFEST.read_text()) or {}


def _iter_strings(node: object, path: str = ""):
    """Yield (dotted-path, value) for every string leaf under `node`."""
    if isinstance(node, dict):
        for key, value in node.items():
            child = f"{path}.{key}" if path else str(key)
            yield from _iter_strings(value, child)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _iter_strings(value, f"{path}[]")
    elif isinstance(node, str):
        yield path, node


def test_manifest_is_populated():
    """Guards against a vacuous pass over an empty index."""
    secrets = _load().get("secrets") or []
    assert len(secrets) >= 100, f"only {len(secrets)} entries — expected the full index"


def test_manifest_instantiates_the_authoritative_schema():
    """Lesson 192: `phonebook coverage misses=0` is NOT proof of instantiation."""
    from secret_rotator.schema import Manifest

    data = _load()
    validated = Manifest.model_validate(data)
    assert len(validated.secrets) == len(data.get("secrets") or [])


def test_manifest_keys_are_all_schema_modelled():
    """The paste vector: an unmodelled key is silently dropped by the schema.

    pydantic here does NOT set extra="forbid", so `raw_value: <credential>`
    would validate fine and sit in a git-tracked file with nothing to stop it.
    This test is the schema-closed gate that replaces that missing constraint.
    """
    from secret_rotator import schema as S

    data = _load()
    known = {
        "root": set(S.Manifest.model_fields),
        "secret": set(S.Secret.model_fields),
        "provider": set(S.Provider.model_fields),
        "rotation": set(S.Rotation.model_fields),
        "consumer": set(S.Consumer.model_fields),
        "location": set(S.Location.model_fields),
        "verify": set(S.Verify.model_fields),
    }

    unmodelled: dict[str, int] = {}
    for secret in data.get("secrets") or []:
        for label in _unmodelled_keys(secret, known):
            unmodelled[label] = unmodelled.get(label, 0) + 1

    assert not unmodelled, (
        "manifest uses keys the schema does not model (paste vector — model them "
        "in secret_rotator/schema.py or add to KNOWN_UNMODELLED_KEYS after proving "
        f"the value is a pointer): {sorted(unmodelled)}"
    )


def _unmodelled_keys(secret: dict, known: dict[str, set[str]]) -> set[str]:
    """Return `section.key` labels the schema does not model for this entry.

    Walks the manifest structurally: each mapping draws its keys from a schema
    section, and a nested `verify` block is checked against Verify on its own.
    Labels already documented in KNOWN_UNMODELLED_KEYS are filtered out.
    """
    found: set[str] = set()

    # Keys whose value is a nested section with its own schema, or a free-form
    # map. Recursing into these against the parent vocabulary reports every
    # child key as unmodelled, which is noise, not signal.
    NESTED_SECTION = {"provider", "rotation", "consumers", "locations"}
    FREEFORM_MAP = {"headers", "restart", "scopes", "google_api_targets", "verify"}

    def check(section: str, node: object, prefix: str) -> None:
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            if key in NESTED_SECTION or key in FREEFORM_MAP:
                if key == "verify" and isinstance(value, dict):
                    check("verify", value, f"{prefix}verify.")
                continue
            if key not in known[section]:
                found.add(prefix + key)
            if isinstance(value, dict):
                check(section, value, prefix)

    check("secret", secret, "")
    check("provider", secret.get("provider") or {}, "provider.")
    check("rotation", secret.get("rotation") or {}, "rotation.")
    for consumer in secret.get("consumers") or []:
        check("consumer", consumer, "consumer.")
    for location in secret.get("locations") or []:
        check("location", location, "location.")
        if isinstance(location, dict):
            check("verify", location.get("verify") or {}, "location.verify.")

    return {label for label in found if label not in KNOWN_UNMODELLED_KEYS}


# Entries known to carry a REAL credential in the index, pending rotation.
#
# INTENTIONALLY EMPTY as of 2026-09-27. It previously held
# `servicios-staging-postgres`, on the report that its
# `consumers[].value_template` embedded a real password across 11 tracked
# files. That report was WRONG: the credential slot holds `{value}`, a
# 7-character brace-wrapped identifier — no upper case, no digits, and the
# field is literally named `value_template`. It is the index working correctly.
#
# The root cause was the `url-embedded-credential` pattern above, which
# classified a templated URL as a leak. It is now placeholder-aware, so the
# manifest is scanned with nothing allowlisted and nothing deferred.
#
# If a genuine credential is ever found here, list the entry NAME only (never
# the value) and it will be reported as a warning rather than a failure, so CI
# stays green while remediation is scheduled.
PENDING_ROTATION_ENTRIES = frozenset()


def test_value_templates_use_placeholders_not_literals():
    """Every `value_template` must interpolate; none may hardcode a secret.

    This is the positive counterpart to the credential scan: it asserts the
    templating convention positively, so a future edit that hardcodes a value
    fails on a specific, readable assertion instead of relying on the
    field-agnostic shapes alone. Also documents the 2026-09-27 false positive —
    `postgresql://servicios_staging_new:{value}@35.237.247.204:5432/...` is
    correct and must not be "fixed" into a leak report.
    """
    templates = [
        (s.get("name", "<unnamed>"), leaf)
        for s in _load().get("secrets") or []
        for path, leaf in _iter_strings(s)
        if path.endswith("value_template")
    ]
    assert templates, "no value_template fields found — convention check is vacuous"

    # Index-based, so an entry with several templates is reported when ANY of
    # them is hardcoded — a name-membership check silently drops that case.
    hardcoded = sorted({name for name, v in templates if not re.search(r"\{+\s*[A-Za-z_]", v)})
    assert not hardcoded, (
        "value_template must interpolate a placeholder, e.g. "
        "`postgresql://user:{value}@host/db`. Hardcoded in entries: "
        f"{hardcoded}"
    )


def test_manifest_contains_no_credential_material():
    """No string leaf may carry credential-shaped material, in any field.

    Entries listed in PENDING_ROTATION_ENTRIES are reported as warnings, not
    failures, so CI stays green while the remediation is scheduled. They are
    still enumerated in the failure text of a scan so the debt stays visible.
    """
    violations: list[str] = []
    deferred: list[str] = []
    scanned = 0

    for secret in _load().get("secrets") or []:
        name = secret.get("name", "<unnamed>")
        deferred_entry = name in PENDING_ROTATION_ENTRIES
        for path, value in _iter_strings(secret):
            scanned += 1
            for label, pattern in CREDENTIAL_SHAPES:
                if pattern.search(value):
                    line = f"{name} :: {path} -> {label} (len={len(value)})"
                    (deferred if deferred_entry else violations).append(line)

    assert scanned > 1000, f"only {scanned} string leaves scanned — coverage collapsed"
    if deferred:
        print(
            "\nWARNING: pending-rotation entries still carry credential material "
            f"({len(deferred)} leaf/leaves). Rotate and templatise, then remove from "
            f"PENDING_ROTATION_ENTRIES:\n  " + "\n  ".join(sorted(set(deferred)))
        )
    assert not violations, "manifest must stay value-free; found:\n" + "\n".join(
        violations
    )


def test_every_entry_names_a_provider_and_consumer():
    """An entry that names nowhere to fetch the value is a placeholder.

    This is the failure mode that makes the phonebook look broken at rotation
    time: the entry exists, the docs list it, but rotation has no target.
    """
    incomplete = [
        s.get("name", "<unnamed>")
        for s in _load().get("secrets") or []
        if not (s.get("provider") or {}).get("kind") or not s.get("consumers")
    ]
    assert not incomplete, f"entries missing provider.kind or consumers: {incomplete}"


def test_phonebook_regen_fails_closed_without_the_redactor():
    """A missing redactor must abort the render, never silently skip it.

    `cmd_audit_regen_phonebook` used to guard its value-free post-filter with
    `except ImportError: pass`, so a missing/unimportable redactor produced
    a PHONEBOOK.md with redaction simply *not applied* — and reported success.
    That is the worst possible failure mode: the value-free property is the
    entire justification for letting agents read the manifest, and the one path
    that can violate it is the one that failed open.

    Blocks `leakguard`, which is what `cli._load_redact` actually imports. This
    test previously blocked `phonebook`; after redact moved to leakguard the
    block became a no-op and the test went vacuous — it asserted a property it
    no longer exercised. `_load_redact` is the single source of truth for which
    module is required, and this test must track it.
    """
    import sys

    from secret_rotator import cli

    saved = {k: v for k, v in sys.modules.items() if k == "leakguard" or k.startswith("leakguard.")}
    # Set unconditionally, not just for already-imported names: a `None` entry
    # in sys.modules makes `from leakguard... import` raise ImportError, and if
    # the module had not been imported yet there would be nothing to block.
    for name in ("leakguard", "leakguard.redact"):
        sys.modules[name] = None
    try:
        with pytest.raises(RuntimeError, match="refusing to write an unredacted"):
            cli._load_redact()
    finally:
        for name in ("leakguard", "leakguard.redact"):
            sys.modules.pop(name, None)
        sys.modules.update(saved)


def test_phonebook_regen_applies_the_redactor_when_available():
    """Counterpart to the fail-closed test: the happy path must still work.

    Guards against 'fixing' the open failure by simply dropping the redaction.
    """
    from secret_rotator import cli

    redact = cli._load_redact()
    assert callable(redact)
    probe = "postgresql://someuser:sup3rs3cr3tvalue@10.0.0.5:5432/db"
    assert "sup3rs3cr3tvalue" not in redact(probe), "redactor stopped masking credentials"
