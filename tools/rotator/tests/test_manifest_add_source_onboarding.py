"""`manifest add-source` must be safe to use as an onboarding path.

A second agent onboarding a new secret has to be able to: see what will be
written before it is written, register a non-rbw source of truth, and get an
entry that the rotation engine will actually accept. None of that worked. The
three defects pinned here:

1. `format=sops` was a hard `exit 2` stub — one onboardable SoT, no choice.
2. No `--dry-run`, so a metadata-mutating command could not be previewed.
3. New entries were minted with `consumers: []`. That is schema-VALID
   (`consumers: list[Consumer]` has no min_length) and yet engine.py refuses to
   rotate any secret lacking a `rotation_log` consumer with `log_file` set. So
   onboarding silently produced an unrotatable entry.

Plus the write-safety properties the original command did have — fail-closed
vault probing, and byte-identical manifest on every abort path — which must
survive the rewrite.

The "valid" helper in each test builds a real `schema.Manifest` on the result.
Assertion by exit code alone would pass against a command that wrote garbage
into the file.
"""
from __future__ import annotations

import difflib
from pathlib import Path
from unittest.mock import patch

import pytest
import typer
import yaml
from typer.testing import CliRunner

from secret_rotator import manifest_manager
from secret_rotator.cli import app
from secret_rotator.manifest_manager import EXIT_VAULT_UNKNOWN, EXIT_WOULD_BE_INVALID
from secret_rotator.schema import Manifest

runner = CliRunner()

VALID = yaml.safe_dump(
    {
        "schema_version": 1,
        "secrets": [
            {
                "name": "demo-existing",
                "classification": "api",
                "provider": {"kind": "manual", "key_name": "demo-existing"},
                "consumers": [{"kind": "vw_entry", "vw_item_name": "demo-existing", "vw_field": "password"}],
                "rotation": {"cadence_days": 90, "grace_period_sec": 0},
                "last_rotated": "2026-05-29",
                "locations": [
                    {"host": "mac", "format": "rbw", "role": "source_of_truth", "vault_item": "demo-existing"},
                ],
            }
        ],
    },
    sort_keys=False,
)


@pytest.fixture
def mf(tmp_path: Path) -> Path:
    p = tmp_path / "secrets-manifest.yaml"
    p.write_text(VALID)
    return p


# --- the three onboarding gaps ------------------------------------------------

def test_dry_run_writes_nothing(mf: Path):
    """--dry-run must leave the manifest byte-identical."""
    before = mf.read_bytes()
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        r = runner.invoke(app, ["manifest", "add-source", "brand-new", "--manifest", str(mf), "--dry-run"])
    assert r.exit_code == 0, r.output
    assert mf.read_bytes() == before, "dry run mutated the manifest"
    # ...and it must actually show the write, not just decline to do it.
    assert "brand-new" in r.output
    assert "rotation-events.md" in r.output
    assert "DRY RUN" in r.output


def test_dry_run_then_real_write_agrees(mf: Path):
    """The diff preview and the real write must not disagree.

    A preview that renders something other than what gets written is worse than
    no preview: it is a confident lie.
    """
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        dry = runner.invoke(app, ["manifest", "add-source", "preview-me", "--manifest", str(mf), "--dry-run"])
        real = runner.invoke(app, ["manifest", "add-source", "preview-me", "--manifest", str(mf)])
    assert dry.exit_code == real.exit_code == 0
    assert "brand" not in dry.output
    # Exclude the diff's own `+++`/`---` header lines; only real content.
    previewed = [
        line for line in dry.output.splitlines()
        if line.startswith("+") and not line.startswith(("+++", "-"))
    ]
    assert previewed, "dry run showed no additions to preview"
    # Compare against the bytes that actually landed, not a re-render: the point
    # is that the preview described this file, not merely a file like it.
    landed = mf.read_text()
    for line in previewed:
        assert line[1:] in landed, f"previewed line absent from the real write: {line!r}"
    # and the converse: nothing was written that the preview did not show
    added_in_file = {
        line for line in difflib.unified_diff(
            VALID.splitlines(), landed.splitlines(), lineterm="", n=0
        ) if line.startswith("+") and not line.startswith("+++")
    }
    assert added_in_file == {line for line in previewed}, "real write diverged from the preview"


def test_sops_source_of_truth_supported(mf: Path, tmp_path: Path):
    """sops SoT must register, with path+key recorded (schema requires both)."""
    so = tmp_path / "secrets.sops.yaml"
    so.write_text("x: 1\n")
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        r = runner.invoke(
            app,
            ["manifest", "add-source", "sops-item", "--manifest", str(mf),
             "--format", "sops", "--path", str(so), "--key", "tokens.github"],
        )
    assert r.exit_code == 0, r.output
    entry = next(s for s in Manifest.model_validate(yaml.safe_load(mf.read_text())).secrets
                 if s.name == "sops-item")
    loc = entry.locations[0]
    assert loc.format == "sops" and loc.path == str(so) and loc.key == "tokens.github"
    assert loc.role == "source_of_truth" and loc.host == "mac"


def test_sops_missing_inputs_rejected(mf: Path):
    """sops without --path/--key must exit 2 and touch nothing."""
    before = mf.read_bytes()
    for args in (["--format", "sops"], ["--format", "sops", "--path", "/tmp/x"]):
        r = runner.invoke(app, ["manifest", "add-source", "nope", "--manifest", str(mf), *args])
        assert r.exit_code == 2, f"{args} -> {r.exit_code}"
    assert mf.read_bytes() == before


def test_sops_absent_file_refused(mf: Path):
    """A sops SoT that isn't there must not be claimed to be (exit 3, no write)."""
    before = mf.read_bytes()
    r = runner.invoke(
        app,
        ["manifest", "add-source", "ghost", "--manifest", str(mf),
         "--format", "sops", "--path", "/nonexistent/nope.sops.yaml", "--key", "a.b"],
    )
    assert r.exit_code == 3
    assert mf.read_bytes() == before


def test_new_entry_carries_rotation_log(mf: Path):
    """A newly created entry must be rotatable — engine.py's gate, not a guess.

    This is the defect that made onboarding a dead end: the entry validated, so
    every check on the write path passed, and rotation still refused it.
    """
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        r = runner.invoke(app, ["manifest", "add-source", "onboarded", "--manifest", str(mf)])
    assert r.exit_code == 0, r.output
    entry = next(s for s in yaml.safe_load(mf.read_text())["secrets"] if s["name"] == "onboarded")
    logs = [c for c in entry["consumers"] if c.get("kind") == "rotation_log" and c.get("log_file")]
    assert logs, f"new entry has no rotation_log consumer; engine.py will refuse to rotate it: {entry}"
    # and it must satisfy the same gate the engine applies
    Manifest.model_validate(yaml.safe_load(mf.read_text()))


def test_custom_log_file_honoured(mf: Path, tmp_path: Path):
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        r = runner.invoke(
            app, ["manifest", "add-source", "custom", "--manifest", str(mf),
                  "--log-file", "docs/other-log.md"]
        )
    assert r.exit_code == 0, r.output
    entry = next(s for s in yaml.safe_load(mf.read_text())["secrets"] if s["name"] == "custom")
    assert entry["consumers"][0]["log_file"] == "docs/other-log.md"


def test_owner_and_cadence_recorded(mf: Path):
    """Onboarding must not hardcode the owner or a 365-day cadence as a guess."""
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        r = runner.invoke(
            app, ["manifest", "add-source", "owned", "--manifest", str(mf),
                  "--owner", "drmejia", "--classification", "infra-admin", "--cadence-days", "30"]
        )
    assert r.exit_code == 0, r.output
    entry = next(s for s in yaml.safe_load(mf.read_text())["secrets"] if s["name"] == "owned")
    assert entry["owner"] == "drmejia"
    assert entry["classification"] == "infra-admin"
    assert entry["rotation"]["cadence_days"] == 30


# --- write safety must survive the rewrite -------------------------------------

def test_unknown_vault_state_fails_closed(mf: Path):
    """Tri-state probe: only True may write. This is the original F3 fix."""
    before = mf.read_bytes()
    for probe, code in ((None, EXIT_VAULT_UNKNOWN), (False, 3)):
        with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=probe):
            r = runner.invoke(app, ["manifest", "add-source", "unknown-item", "--manifest", str(mf)])
        assert r.exit_code == code, f"probe={probe} -> {r.exit_code}"
        assert mf.read_bytes() == before, f"probe={probe} mutated the manifest"


def test_update_existing_entry_appends_location(mf: Path):
    """The pre-existing entry path must still work and stay idempotent."""
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        r = runner.invoke(app, ["manifest", "add-source", "demo-existing", "--manifest", str(mf)])
        assert r.exit_code == 0, r.output
        after_first = yaml.safe_load(mf.read_text())["secrets"][0]
        assert len(after_first["locations"]) == 1, "rbw SoT already present — must be a no-op"
        r2 = runner.invoke(app, ["manifest", "add-source", "demo-existing", "--manifest", str(mf)])
    assert r2.exit_code == 0
    assert "No-op" in r2.output
    Manifest.model_validate(yaml.safe_load(mf.read_text()))


def test_invalid_result_refused_before_write(mf: Path):
    """A write that would not validate must be refused, not landed.

    Validation is the last gate before the bytes. Without it an invalid entry
    survives until the next `rotate`, which fails far from the edit that caused
    it. `--classification` is a schema Literal, so a bogus value is a cheap way
    to reach a result that must be refused.
    """
    before = mf.read_bytes()
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        r = runner.invoke(
            app, ["manifest", "add-source", "bad-shape", "--manifest", str(mf),
                  "--classification", "not-a-real-classification"]
        )
    assert r.exit_code == EXIT_WOULD_BE_INVALID, f"wrote a schema-invalid manifest: {r.output}"
    assert mf.read_bytes() == before, "refused write still mutated the manifest"
    assert "would not validate" in r.output


def test_lossless_guard_is_actually_invoked(mf: Path):
    """The guard must run on the write path, not merely exist.

    A helper that is correct but never called is the dead-control shape this repo
    keeps finding: authoritative, tested, and contributing nothing. Only a test
    that observes the guard firing during a real write can tell the difference.
    """
    from secret_rotator.manifest_manager import EXIT_WOULD_BE_INVALID as CODE

    before = mf.read_bytes()
    real = manifest_manager._assert_only_target_changed

    def exploding(b, a, name):
        real(b, a, name)
        raise typer.Exit(CODE)  # as if it had detected a lossy round-trip

    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True), \
         patch("secret_rotator.manifest_manager._assert_only_target_changed", exploding):
        r = runner.invoke(app, ["manifest", "add-source", "guarded", "--manifest", str(mf)])
    assert r.exit_code == CODE, f"guard firing did not abort the write: {r.output}"
    assert mf.read_bytes() == before, "write landed despite the guard aborting"


def test_round_trip_may_not_touch_other_entries():
    """The whole-file re-serialisation must be provably lossless outside the target.

    `safe_dump` rewrites the entire manifest and re-wraps every long string, so a
    one-entry edit lands as a few-hundred-line reformat. That is acceptable only
    while it is *lossless*. This is the check that makes it acceptable: re-parse
    both sides and require the sole difference to be the entry being changed. If it
    ever fires, safe_load/safe_dump is not round-tripping this file — silent data
    loss in the source of truth for every secret in it.
    """
    from secret_rotator.manifest_manager import _assert_only_target_changed

    base = yaml.safe_load(VALID)
    # cosmetic re-wrap only: same data, different serialisation -> must pass
    cosmetic = yaml.safe_load(VALID)
    _assert_only_target_changed(base, cosmetic, "demo-existing")

    # a real change to a DIFFERENT entry -> must refuse
    tampered = yaml.safe_load(VALID)
    tampered["secrets"][0]["locations"].append(
        {"host": "pi5", "format": "rbw", "role": "consumer", "vault_item": "smuggled"}
    )
    with pytest.raises(typer.Exit) as exc:
        _assert_only_target_changed(base, tampered, "some-other-secret")
    assert exc.value.exit_code == EXIT_WOULD_BE_INVALID

    # a dropped entry -> must refuse
    dropped = yaml.safe_load(VALID)
    dropped["secrets"] = []
    with pytest.raises(typer.Exit) as exc:
        _assert_only_target_changed(base, dropped, "some-other-secret")
    assert exc.value.exit_code == EXIT_WOULD_BE_INVALID

    # a mutated top-level key -> must refuse
    topkey = yaml.safe_load(VALID)
    topkey["schema_version"] = 2
    with pytest.raises(typer.Exit):
        _assert_only_target_changed(base, topkey, "some-other-secret")


def test_whole_file_reformat_is_flagged(mf: Path):
    """A reformat far larger than the edit must be called out, not slipped past.

    A security manifest arriving as a few-hundred-line diff gets skimmed, and a
    skimmed security diff is worth nothing — so the churn is stated out loud.
    """
    padded = yaml.safe_load(VALID)
    padded["secrets"][0]["notes"] = " ".join(["a long note"] * 60)
    mf.write_text(yaml.safe_dump(padded, sort_keys=False, width=40))
    before_lines = len(mf.read_text().splitlines())

    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=True):
        r = runner.invoke(app, ["manifest", "add-source", "churny", "--manifest", str(mf)])
    assert r.exit_code == 0, r.output
    assert "re-wrapping" in r.output, f"reformat not disclosed to the operator: {r.output}"
    assert before_lines > 0


def test_missing_manifest_exits_2(tmp_path: Path):
    r = runner.invoke(
        app, ["manifest", "add-source", "x", "--manifest", str(tmp_path / "nope.yaml")]
    )
    assert r.exit_code == 2
