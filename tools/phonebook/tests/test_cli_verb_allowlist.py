import subprocess
import sys


def _run_phonebook(*args):
    return subprocess.run(
        [sys.executable, "-m", "phonebook.cli", *args],
        capture_output=True, text=True,
    )


def test_help_lists_only_allowed_verbs():
    r = _run_phonebook("--help")
    assert r.returncode == 0
    out = r.stdout
    for verb in ["use", "where", "list", "coverage"]:
        assert verb in out
    for verb in ["show", "get", "cat", "dump", "print", "export", "fetch", "read"]:
        assert verb not in out


def test_rejected_verb_exits_2():
    for bad in ["show", "get", "cat", "dump", "print", "export"]:
        r = _run_phonebook(bad, "anthropic-api-key")
        assert r.returncode == 2, f"verb {bad!r}: expected exit 2, got {r.returncode}"


def test_rejected_verb_emits_no_value():
    r = _run_phonebook("show", "anthropic-api-key", "sk-ant-leakvalueAAAAAAAAAAAAAAAAAAAAA")
    out = r.stdout + r.stderr
    assert "sk-ant-leakvalueAAAAAAAAAAAAAAAAAAAAA" not in out


def test_abbreviated_verb_rejected():
    r = _run_phonebook("us", "anthropic-api-key")
    assert r.returncode == 2


def test_list_verb_runs(tmp_path):
    manifest = tmp_path / "secrets-manifest.yaml"
    manifest.write_text("schema_version: 1\nsecrets: []\n")
    r = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest), "list"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0
