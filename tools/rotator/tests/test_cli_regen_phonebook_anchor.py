"""`audit regen-phonebook` must write beside the manifest, not beside the cwd.

The output path was `Path("docs/security/PHONEBOOK.md")` — resolved against the
invocation directory. Running the command from any subdirectory therefore created
a stray `./docs/security/PHONEBOOK.md` tree under that subdirectory, left the real
phonebook stale, and reported `wrote docs/security/PHONEBOOK.md` as if it had
done the job. The phonebook is a derived view of the manifest, so it belongs at
`manifest.parent` by construction.

Also pins the shared anchor: `cli.find_manifest_path` and the module
`manifest_manager` uses must be the same rule, not two copies of it.
"""
from __future__ import annotations

from pathlib import Path

import yaml
from typer.testing import CliRunner

from secret_rotator.cli import app, find_manifest_path
from secret_rotator.paths import find_manifest_path as paths_find_manifest_path

runner = CliRunner()

VALID = yaml.safe_dump(
    {
        "schema_version": 1,
        "secrets": [
            {
                "name": "demo",
                "classification": "api",
                "provider": {"kind": "manual", "key_name": "demo"},
                "consumers": [{"kind": "rotation_log", "log_file": "docs/security/rotation-events.md"}],
                "rotation": {"cadence_days": 90, "grace_period_sec": 0},
                "last_rotated": "2026-05-29",
                "locations": [
                    {"host": "mac", "format": "rbw", "role": "source_of_truth", "vault_item": "demo"},
                ],
            }
        ],
    },
    sort_keys=False,
)


def _checkout(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "secrets-manifest.yaml").write_text(VALID)
    return root


def test_output_lands_beside_manifest_not_cwd(tmp_path: Path, monkeypatch):
    """Run from a subdirectory: the phonebook belongs to the manifest's checkout."""
    root = _checkout(tmp_path / "repo")
    subdir = root / "tools" / "rotator"
    subdir.mkdir(parents=True)
    monkeypatch.chdir(subdir)

    r = runner.invoke(app, ["audit", "regen-phonebook"])
    assert r.exit_code == 0, r.output

    expected = root / "docs" / "security" / "PHONEBOOK.md"
    assert expected.exists(), f"phonebook not written beside the manifest; output was: {r.output}"
    # the actual bug: a stray tree created under the invocation directory
    assert not (subdir / "docs").exists(), "regen created a stray docs/ tree under the cwd"
    assert "demo" in expected.read_text()


def test_manifest_walk_from_subdirectory(tmp_path: Path, monkeypatch):
    """The upward walk must find the checkout's own manifest from any depth."""
    root = _checkout(tmp_path / "repo")
    deep = root / "a" / "b" / "c"
    deep.mkdir(parents=True)
    monkeypatch.chdir(deep)
    assert find_manifest_path() == root / "secrets-manifest.yaml"


def test_explicit_out_still_wins(tmp_path: Path, monkeypatch):
    """--out is an explicit destination and must not be overridden."""
    root = _checkout(tmp_path / "repo")
    monkeypatch.chdir(root)
    dest = tmp_path / "elsewhere" / "BOOK.md"
    r = runner.invoke(app, ["audit", "regen-phonebook", "--out", str(dest)])
    assert r.exit_code == 0, r.output
    assert dest.exists()
    assert not (root / "docs").exists()


def test_single_shared_anchor():
    """cli and manifest_manager must resolve the manifest by the same rule.

    Two copies of one rule is the drift shape this repo keeps paying for; the
    rewrite consolidated them into `paths.py`, and this is the tripwire.
    """
    assert find_manifest_path is paths_find_manifest_path
