import textwrap
import subprocess
import sys


def test_use_refuses_when_no_mac_sot(tmp_path):
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    manifest.write_text(textwrap.dedent("""
        schema_version: 1
        secrets:
          - name: orphan-key
            provider: {kind: manual}
            consumers:
              - kind: rotation_log
                log_file: x
        """).strip())
    phonebook.write_text("# PHONEBOOK\n")
    import os, time
    time.sleep(0.01)
    os.utime(phonebook, None)
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(phonebook), "use", "orphan-key", "--", "echo", "x"],
        capture_output=True, text=True,
    )
    assert r.returncode == 5
    assert "no source_of_truth" in (r.stdout + r.stderr).lower() or "rbw add" in (r.stdout + r.stderr)


def test_use_not_found_exits_4(tmp_path):
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    manifest.write_text("schema_version: 1\nsecrets: []\n")
    phonebook.write_text("# PHONEBOOK\n")
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(phonebook), "use", "missing", "--", "echo", "x"],
        capture_output=True, text=True,
    )
    assert r.returncode == 4
