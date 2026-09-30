import os
import subprocess
import sys


def test_stale_phonebook_blocks_use(tmp_path):
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    phonebook.write_text("# PHONEBOOK\n")
    manifest.write_text("schema_version: 1\nsecrets: []\n")
    # Manifest WELL past the 2s grace window → genuine staleness.
    new_mtime = phonebook.stat().st_mtime + 5
    os.utime(manifest, (new_mtime, new_mtime))
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(phonebook), "use", "anything", "--", "echo", "x"],
        capture_output=True, text=True,
    )
    assert r.returncode == 7
    assert "older" in r.stderr.lower() or "stale" in r.stderr.lower()


def test_stale_phonebook_warns_only_on_diagnostic(tmp_path):
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    phonebook.write_text("# PHONEBOOK\n")
    manifest.write_text("schema_version: 1\nsecrets: []\n")
    new_mtime = phonebook.stat().st_mtime + 5
    os.utime(manifest, (new_mtime, new_mtime))
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(phonebook), "list"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
    assert "older" in r.stderr.lower() or "stale" in r.stderr.lower()


def test_grace_window_no_false_positive(tmp_path):
    # Manifest only ~1s newer than PHONEBOOK.md — WITHIN the 2s grace window.
    # A `git checkout` writes both in the same second with sub-second ordering
    # that makes the doc look "older"; that must NOT be flagged stale (the FP
    # that fatally blocked `use` with exit 7). See cli._check_startup_mtime +
    # memory feedback_phonebook_use_exit7_stale_mtime_false_positive.
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    phonebook.write_text("# PHONEBOOK\n")
    manifest.write_text("schema_version: 1\nsecrets: []\n")
    new_mtime = phonebook.stat().st_mtime + 1
    os.utime(manifest, (new_mtime, new_mtime))
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(phonebook), "list"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, f"grace-window FP: rc={r.returncode} stderr={r.stderr}"
    assert "older" not in r.stderr.lower() and "stale" not in r.stderr.lower()
