"""Sentinel redact test — prove helper stream is value-free."""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

SENTINEL = "FAKE-PHONEBOOK-TEST-VALUE-7263782456"


def test_sentinel_survives_redact():
    """Guard test (P1-2): redact must NOT scrub the sentinel itself.
    If a future regex change scrubs SENTINEL, the absence-assertions below
    become tautological and silently always pass — this guard catches that."""
    from phonebook.redact import redact
    assert redact(SENTINEL) == SENTINEL, (
        f"redact scrubbed SENTINEL — choose a different sentinel string "
        f"and re-check against tools/phonebook/redact.py REDACT_PATTERNS"
    )


def test_sentinel_absent_from_helper_streams(tmp_path):
    """phonebook use with a mocked rbw value injects SENTINEL into wrapped cmd via stdin,
    but NEVER emits SENTINEL on helper's own stdout/stderr/argv."""
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    manifest.write_text(textwrap.dedent(f"""
        schema_version: 1
        secrets:
          - name: sandbox-sentinel-key
            classification: api
            provider: {{kind: manual}}
            consumers:
              - kind: vw_entry
                vw_item_name: sandbox-sentinel-key
            locations:
              - host: mac
                format: rbw
                role: source_of_truth
                vault_item: sandbox-sentinel-key
        """).strip())
    phonebook.write_text("# PHONEBOOK\n")
    # Deterministic mtime: phonebook newer than manifest
    new_mtime = manifest.stat().st_mtime + 1
    os.utime(phonebook, (new_mtime, new_mtime))

    # PATH-shim rbw so subprocess.run(["rbw", "get", "--field", "password", ...]) returns SENTINEL
    shim_dir = tmp_path / "shims"
    shim_dir.mkdir()
    rbw_shim = shim_dir / "rbw"
    rbw_shim.write_text(f"#!/bin/sh\nprintf '%s' '{SENTINEL}'\n")
    rbw_shim.chmod(0o755)

    env = {**os.environ, "PATH": f"{shim_dir}:{os.environ.get('PATH', '')}"}
    # Wrapped subprocess: python that reads stdin and exits 0 iff stdin == SENTINEL, else exit 9
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(phonebook),
         "use", "sandbox-sentinel-key", "--",
         sys.executable, "-c", f"import sys; sys.exit(0 if sys.stdin.read().strip() == '{SENTINEL}' else 9)"],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 0, (
        f"wrapped cmd did not receive SENTINEL via stdin (rc={r.returncode}); "
        f"stdout={r.stdout!r} stderr={r.stderr!r}"
    )
    assert SENTINEL not in r.stdout, f"SENTINEL leaked to stdout: {r.stdout!r}"
    assert SENTINEL not in r.stderr, f"SENTINEL leaked to stderr: {r.stderr!r}"


def test_xtrace_shellopts_refuses(tmp_path):
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    manifest.write_text("schema_version: 1\nsecrets: []\n")
    phonebook.write_text("# PHONEBOOK\n")
    new_mtime = manifest.stat().st_mtime + 1
    os.utime(phonebook, (new_mtime, new_mtime))
    env = {**os.environ, "SHELLOPTS": "xtrace"}
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(phonebook), "use", "anything", "--", "echo", "x"],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 6, f"expected exit 6 for SHELLOPTS=xtrace, got {r.returncode}"


def test_custom_ps4_refuses(tmp_path):
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    manifest.write_text("schema_version: 1\nsecrets: []\n")
    phonebook.write_text("# PHONEBOOK\n")
    new_mtime = manifest.stat().st_mtime + 1
    os.utime(phonebook, (new_mtime, new_mtime))
    env = {**os.environ, "PS4": "+CUSTOM "}
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(phonebook), "use", "anything", "--", "echo", "x"],
        capture_output=True, text=True, env=env,
    )
    assert r.returncode == 6, f"expected exit 6 for custom PS4, got {r.returncode}"
