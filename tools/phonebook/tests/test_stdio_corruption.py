"""Regression tests for the MCP stdio corruption / hang class of failures.

Background (OpenCode logs Oct–Dec 2026, 752 "mcp transport error" events):
commands run via phonebook_use inherited the server's fd 1/fd 2, so child
output (docker pull progress, curl bodies, df listings) landed on the MCP
JSON-RPC stream → "Invalid MCP stdio message" → desync → the session saw
phonebook as hung or crashed. Separately, a never-exiting child blocked the
request loop forever.

Contract under test:
- child stdout/stderr must never reach fd 1/fd 2 while the server serves a
  `use` call (fd-level, not just Python-level redirect);
- a child that exceeds its budget is killed (whole process group) and the
  tool fails closed with EXIT_GENERIC instead of wedging;
- _rbw_get_value must not block forever on a locked rbw agent;
- _dispatch must never raise SystemExit (it escapes `except Exception`).
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import pytest

TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

mcp = pytest.importorskip("mcp", reason="mcp extra not installed")
import mcp_server  # noqa: E402
from phonebook import readers  # noqa: E402
from phonebook import resolve  # noqa: E402
import phonebook.cli as pb_cli  # noqa: E402

CORRUPT = "FDCORRUPT-DOCKER-PULL-registry.iad"


@pytest.fixture()
def manifest(tmp_path: Path) -> Path:
    m = tmp_path / "secrets-manifest.yaml"
    m.write_text(
        """
schema_version: 2
secrets:
- name: alpha-api-key
  owner: tester
  classification: api
  locations:
  - host: mac
    format: rbw
    role: source_of_truth
    vault_item: alpha-vault-item
""")
    return m


@pytest.fixture()
def patched_paths(monkeypatch, manifest):
    monkeypatch.setenv("PHONEBOOK_MANIFEST", str(manifest))
    monkeypatch.setenv("PHONEBOOK_DOC", str(manifest.parent / "PHONEBOOK.md"))
    (manifest.parent / "PHONEBOOK.md").write_text("# PHONEBOOK\n\n| Name | x |\n|---|---|\n")


def test_child_output_never_reaches_fd1(monkeypatch, patched_paths, capfd):
    """The `use` path must redirect fd 1/fd 2 while a child runs — even when
    the child writes OS-level (bypassing any Python redirect_stdout)."""

    def leaky_cmd_use(*args, **kwargs):
        # Mimic readers.run_rbw_form: child spawned with fds inherited.
        proc = subprocess.Popen(
            ["sh", "-c", f"echo {CORRUPT}; echo {CORRUPT}-ERR >&2"],
            stdin=subprocess.PIPE)
        proc.communicate(input=b"synthetic-value")
        return 0

    monkeypatch.setattr(resolve, "cmd_use", leaky_cmd_use)
    res = mcp_server.phonebook_use("alpha-api-key", ["true"])
    assert res["ok"] is True
    captured = capfd.readouterr()
    assert CORRUPT not in captured.out, "child stdout leaked onto fd 1 (MCP stream)"
    assert CORRUPT not in captured.err, "child stderr leaked onto fd 2"
    assert captured.out == "", "fd 1 must stay clean (JSON-RPC only)"


def test_timeout_kills_child_and_fails_closed(monkeypatch, patched_paths):
    """A non-exiting child is killed at the budget and returns EXIT_GENERIC,
    not a wedged call."""
    monkeypatch.setattr(readers, "_rbw_get_value", lambda v: "SYNTHETIC-VALUE")
    monkeypatch.setenv("PHONEBOOK_MCP_USE_TIMEOUT", "0.5")
    start = time.monotonic()
    res = mcp_server.phonebook_use("alpha-api-key", ["sleep", "30"])
    elapsed = time.monotonic() - start
    assert elapsed < 5, f"use() blocked {elapsed:.1f}s — timeout did not fire"
    assert res["ok"] is False
    assert res["exit"] == pb_cli.EXIT_GENERIC


def test_cmd_use_timeout_via_readers(monkeypatch, manifest):
    """resolve.cmd_use honors the timeout kwarg and kills the child tree."""
    monkeypatch.setenv("PHONEBOOK_MANIFEST", str(manifest))
    monkeypatch.setattr(readers, "_rbw_get_value", lambda v: "SYNTHETIC-VALUE")
    start = time.monotonic()
    rc = resolve.cmd_use(manifest, "alpha-api-key", ["sleep", "30"], timeout=0.5)
    elapsed = time.monotonic() - start
    assert rc == pb_cli.EXIT_GENERIC
    assert elapsed < 5


def test_rbw_get_value_has_its_own_budget(monkeypatch):
    """A locked rbw agent must not block forever under MCP."""
    def fake_run(*args, **kwargs):
        assert kwargs.get("timeout") == readers._RBW_TIMEOUT
        raise subprocess.TimeoutExpired(cmd="rbw", timeout=kwargs["timeout"])

    monkeypatch.setattr("subprocess.run", fake_run)
    with pytest.raises(RuntimeError, match="rbw unlock"):
        readers._rbw_get_value("any-item")


def test_timeout_disabled_via_env(monkeypatch):
    monkeypatch.setenv("PHONEBOOK_MCP_USE_TIMEOUT", "0")
    assert mcp_server._use_timeout() is None


def test_timeout_default_is_300(monkeypatch):
    monkeypatch.delenv("PHONEBOOK_MCP_USE_TIMEOUT", raising=False)
    assert mcp_server._use_timeout() == 300.0


def test_dispatch_unknown_verb_returns_usage_not_systemexit():
    """SystemExit escapes `except Exception` in the tool wrapper — a crash
    class seen in the field. _dispatch must return a code instead."""
    rc = mcp_server._dispatch(["list"])
    assert rc == pb_cli.EXIT_USAGE


def test_sops_timeout_kills_both_processes(monkeypatch):
    """sops source process hanging → both src and consumer get killed."""
    killed = []

    class FakeStdout:
        def close(self):
            pass

    class FakeProc:
        pid = 4242
        returncode = 0

        def __init__(self, kind):
            self.kind = kind
            self.stdout = FakeStdout()

        def wait(self, timeout=None):
            if timeout is not None:
                raise subprocess.TimeoutExpired(cmd="sops", timeout=timeout)
            return 0

    procs = []

    def fake_popen(args, **kwargs):
        p = FakeProc("src" if args[0] == "sops" else "consumer")
        procs.append(p)
        return p

    def fake_kill_tree(proc):
        killed.append(proc.kind)

    monkeypatch.setattr("subprocess.Popen", fake_popen)
    monkeypatch.setattr(readers, "_kill_tree", fake_kill_tree)
    with pytest.raises(subprocess.TimeoutExpired):
        readers.run_sops_form("x.yaml", "k", ["true"], timeout=0.25)
    assert killed == ["src", "consumer"]