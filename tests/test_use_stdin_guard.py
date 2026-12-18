# SPDX-License-Identifier: Apache-2.0
"""Tests for `phonebook use` stdin-interpreter guard and `--env VAR`."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from phonebook.cli import EXIT_USAGE, main
from phonebook.resolve import _is_interpreter_reading_code_from_stdin, cmd_use


def _write_manifest(tmp_path: Path) -> tuple[Path, Path]:
    manifest = tmp_path / "secrets-manifest.yaml"
    doc = tmp_path / "PHONEBOOK.md"
    manifest.write_text(
        "schema_version: 2\nsecrets:\n"
        "  - name: demo-pat\n"
        "    provider: {kind: generate, generate_recipe: alphanum}\n"
        "    locations: [{host: mac, format: rbw, role: source_of_truth, vault_item: demo-pat}]\n"
        "    consumers: [{kind: rotation_log, log_file: rotation-events.md}]\n"
    )
    doc.write_text("# PHONEBOOK\n")
    return manifest, doc


def test_interpreter_stdin_detection():
    for bad in (
        ["python3", "-"],
        ["/usr/bin/python3.14", "-u", "-"],
        ["python3"],
        ["bash", "-s"],
        ["sh"],
        ["node", "-"],
    ):
        assert _is_interpreter_reading_code_from_stdin(bad) is True, bad

    for ok in (
        ["python3", "-c", "import sys; print(len(sys.stdin.read()))"],
        ["python3", "script.py"],
        ["bash", "-c", "cat >/dev/null"],
        ["node", "-e", "process.exit(0)"],
        ["curl", "-sS", "-K", "-"],
    ):
        assert _is_interpreter_reading_code_from_stdin(ok) is False, ok


def test_use_refuses_stdin_code_interpreter_before_fetch(tmp_path: Path, monkeypatch, capsys):
    manifest, _ = _write_manifest(tmp_path)
    called = False

    def boom(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("secret fetch must not happen when interpreter reads code from stdin")

    monkeypatch.setattr("phonebook.readers.run_rbw_form", boom)

    for cmd in (["python3", "-"], ["python3"], ["bash", "-s"], ["node", "-"]):
        rc = cmd_use(manifest, "demo-pat", ["--", *cmd])
        assert rc == EXIT_USAGE
        assert called is False
        err = capsys.readouterr().err
        assert "traceback leak risk" in err
        assert "--env VAR" in err


def test_use_allows_inline_and_script_file_in_stdin_mode(tmp_path: Path, monkeypatch, capsys):
    manifest, _ = _write_manifest(tmp_path)
    calls = []

    def fake_rbw(vault_item, cmd, prefer_stdin, env_var=None, timeout=None):
        calls.append((vault_item, cmd, prefer_stdin, env_var))
        return 0

    monkeypatch.setattr("phonebook.readers.run_rbw_form", fake_rbw)
    monkeypatch.setenv("PHONEBOOK_LOOKUP_LOG", str(tmp_path / "lookups.log"))

    assert cmd_use(manifest, "demo-pat", ["--", "python3", "-c", "pass"]) == 0
    assert cmd_use(manifest, "demo-pat", ["--", "python3", "check.py"]) == 0
    assert len(calls) == 2
    assert calls[0][2] is True and calls[0][3] is None
    err = capsys.readouterr().err
    assert "via stdin into: python3" in err


def test_use_env_mode_allows_stdin_script_and_rejects_invalid_var(tmp_path: Path, monkeypatch, capsys):
    manifest, doc = _write_manifest(tmp_path)
    monkeypatch.setenv("PHONEBOOK_LOOKUP_LOG", str(tmp_path / "lookups.log"))

    rc_bad = main(["--manifest", str(manifest), "--phonebook", str(doc), "use", "--env", "123-BAD", "demo-pat", "--", "python3", "-"])
    assert rc_bad == EXIT_USAGE
    assert "valid environment variable name" in capsys.readouterr().err

    monkeypatch.setattr("phonebook.readers._rbw_get_value", lambda _item: "demo-secret-value")
    captured = {}

    def fake_popen(cmd, env=None, **_kwargs):
        captured["cmd"] = cmd
        captured["env_val"] = env.get("MY_SECRET")
        class _P:
            returncode = 0
            def communicate(self, input=None, timeout=None):
                captured["stdin_input"] = input
                return b"", b""
        return _P()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    rc_ok = main(["--manifest", str(manifest), "--phonebook", str(doc), "use", "--env", "MY_SECRET", "demo-pat", "--", "python3", "-"])
    assert rc_ok == 0
    assert captured["env_val"] == "demo-secret-value"
    assert captured["stdin_input"] is None
    err = capsys.readouterr().err
    assert "via env:MY_SECRET into: python3" in err
    assert "demo-secret-value" not in err
