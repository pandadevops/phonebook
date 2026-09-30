"""PAN-998 (C) — `phonebook use` emits a stderr breadcrumb confirming the stdin
injection happened (so agents don't conclude the helper is broken), and the
not-found path suggests `phonebook find`. Breadcrumb NEVER carries the value."""
import os
import textwrap
import subprocess
import sys


def test_use_emits_injection_breadcrumb(tmp_path):
    binr = tmp_path / "bin"
    binr.mkdir()
    (binr / "rbw").write_text('#!/bin/sh\necho "SENTINELVALUE"\n')
    (binr / "rbw").chmod(0o755)
    mf = tmp_path / "secrets-manifest.yaml"
    pb = tmp_path / "PHONEBOOK.md"
    mf.write_text(textwrap.dedent("""
        schema_version: 1
        secrets:
          - name: demo-key
            provider: {kind: manual}
            locations:
              - {host: mac, format: rbw, role: source_of_truth, vault_item: demo-key}
        """).strip() + "\n")
    pb.write_text("# PHONEBOOK\n")
    env = os.environ.copy()
    env["PATH"] = str(binr) + os.pathsep + env["PATH"]
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(mf),
         "--phonebook", str(pb), "use", "demo-key", "--", "cat"],
        capture_output=True, text=True, env=env)
    assert "[phonebook] injected" in r.stderr
    assert "demo-key" in r.stderr
    # value must NOT appear in the breadcrumb (it's on stderr); it may appear in
    # stdout because `cat` echoes its stdin — that's the wrapped cmd's own output.
    assert "SENTINELVALUE" not in r.stderr


def test_use_not_found_suggests_find(tmp_path):
    mf = tmp_path / "secrets-manifest.yaml"
    pb = tmp_path / "PHONEBOOK.md"
    mf.write_text("schema_version: 1\nsecrets: []\n")
    pb.write_text("# PHONEBOOK\n")
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(mf),
         "--phonebook", str(pb), "use", "ponetepilas-bot-token", "--", "echo", "x"],
        capture_output=True, text=True)
    assert r.returncode == 4
    assert "phonebook find" in r.stderr
