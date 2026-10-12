"""Tests for the phonebook MCP server (value-free adapter over the CLI).

Test contract:
- No real vault, no real secrets: fixtures are synthetic, value-free.
- Sentinel assertions: value-shaped strings must never survive any tool output.
- Fail-closed: unknown key / no-SoT / empty argv must not run a subprocess.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

TOOLS_DIR = Path(__file__).resolve().parent.parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

mcp = pytest.importorskip("mcp", reason="mcp extra not installed (pip install -e 'tools/phonebook[mcp]')")
import mcp_server  # noqa: E402
from phonebook import resolve  # noqa: E402
import phonebook.cli as pb_cli  # noqa: E402

SENTINEL = "ghp_" + "A" * 36  # matches leakguard GITHUB_PAT shape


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
  consumers:
  - kind: env_var
    host: pi5
    env_var: ALPHA_API_KEY
    env_path: /home/tester/sources.env
- name: consumer-only-key
  owner: tester
  classification: api
  consumers:
  - kind: ssh_env
    host: d8vee@192.168.0.242
    env_var: CONSUMER_ONLY
    env_path: /home/tester/sources.env
    ssh_key: ~/.ssh/test_key
- name: smuggled-value-key
  owner: tester
  classification: api
  locations: []
  notes: "value-free index: fields below must never be emitted"
""")
    return m


@pytest.fixture()
def patched_paths(monkeypatch, manifest):
    monkeypatch.setenv("PHONEBOOK_MANIFEST", str(manifest))
    monkeypatch.setenv("PHONEBOOK_DOC", str(manifest.parent / "PHONEBOOK.md"))
    (manifest.parent / "PHONEBOOK.md").write_text("# PHONEBOOK\n\n| Name | x |\n|---|---|\n")


def test_clean_redacts_sentinel():
    out = mcp_server._clean(f"boom {SENTINEL} tail")
    assert SENTINEL not in out
    assert "<REDACTED:" in out


def test_clean_clamps_size():
    assert len(mcp_server._clean("x" * 500_000)) <= mcp_server.MAX_TEXT


def test_manifest_load_drops_value_bearing_fields(monkeypatch, tmp_path):
    m = tmp_path / "m.yaml"
    m.write_text(
        "secrets:\n- name: leaky\n  value: sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "  locations:\n  - host: mac\n    format: rbw\n    role: source_of_truth\n"
        "    vault_item: vi\n    path: /tmp/x\n")
    monkeypatch.setenv("PHONEBOOK_MANIFEST", str(m))
    loaded = mcp_server._load_secrets(mcp_server._default_path_manifest())
    assert loaded[0]["value"] == "<VALUE-BEARING-FIELD-DROPPED>"


def test_find_hits_and_miss(patched_paths):
    out = mcp_server.phonebook_find("alpha")
    assert "alpha-api-key" in out and SENTINEL not in out
    assert "[exit 0]" in out
    miss = mcp_server.phonebook_find("zzznope")
    assert "[exit 4]" in miss


def test_where_metadata_and_host_recipe(patched_paths):
    out = mcp_server.phonebook_where("alpha-api-key")
    assert "host=mac format=rbw role=source_of_truth" in out
    with_host = mcp_server.phonebook_where("consumer-only-key",
                                           host="d8vee@192.168.0.242")
    assert "ssh " in with_host
    assert "set -a" in with_host
    assert SENTINEL not in with_host


def test_where_unknown_key_fails_closed(patched_paths):
    out = mcp_server.phonebook_where("nope-key")
    assert "[exit 4]" in out
    assert SENTINEL not in out


def test_list_and_filters(patched_paths):
    out = mcp_server.phonebook_list()
    assert "alpha-api-key" in out and "consumer-only-key" in out
    # cmd_list filters on locations[] hosts only — alpha's mac location matches
    mac = mcp_server.phonebook_list(host="mac")
    assert "alpha-api-key" in mac
    assert "consumer-only-key" not in mac  # consumers[] hosts are not listed


def test_use_unknown_key_never_runs(monkeypatch, patched_paths):
    ran = []
    monkeypatch.setattr(resolve, "cmd_use", lambda *a, **k: ran.append(1) or 0)
    res = mcp_server.phonebook_use("ghost-key", ["true"])
    assert res["ok"] is False
    assert ran == []  # subprocess dispatch never reached


def test_use_no_sot_fails_loud(patched_paths, capsys):
    res = mcp_server.phonebook_use("consumer-only-key", ["true"])
    captured = capsys.readouterr()
    # CLI's stderr refusal must surface in the tool result, not vanish
    assert res["ok"] is False
    assert "exit" in res and res["exit"] == pb_cli.EXIT_NO_SOT
    assert "source_of_truth" in captured.err


def test_use_empty_argv_fails_closed(patched_paths):
    res = mcp_server.phonebook_use("alpha-api-key", [])
    assert res == {"ok": False, "error": "empty command vector"}


def test_use_returns_breadcrumb_only(monkeypatch, patched_paths):
    monkeypatch.setattr(resolve, "cmd_use", lambda *a, **k: 0)
    res = mcp_server.phonebook_use("alpha-api-key", ["curl", "https://x"])
    assert res == {"ok": True, "injected": "alpha-api-key", "program": "curl", "exit": 0}


def test_use_exception_is_redacted(monkeypatch, patched_paths):
    def boom(*a, **k):
        raise RuntimeError(f"rbw failed for {SENTINEL}")
    monkeypatch.setattr(resolve, "cmd_use", boom)
    res = mcp_server.phonebook_use("alpha-api-key", ["true"])
    assert res["ok"] is False
    assert SENTINEL not in json.dumps(res)


def test_use_xtrace_refused(monkeypatch, patched_paths):
    monkeypatch.setenv("SHELLOPTS", "xtrace")
    res = mcp_server.phonebook_use("alpha-api-key", ["true"])
    assert res["ok"] is False
    assert "xtrace" in res["error"].lower()


def test_no_tool_name_leaks_value_verbs():
    from mcp.server.fastmcp import FastMCP
    tools = list(mcp_server.mcp._tool_manager._tools.keys())  # noqa: SLF001
    assert set(tools) == {
        "phonebook_find", "phonebook_where", "phonebook_list",
        "phonebook_coverage", "phonebook_doctor", "phonebook_use",
    }
    # no read-style verb is exposed (REJECTED_VERBS contract)
    for banned in ("show", "get", "cat", "dump", "print", "export", "fetch", "read"):
        assert not any(banned == t.split("_")[-1] for t in tools)


def test_exit_code_map_matches_cli():
    for attr in ("EXIT_OK", "EXIT_USAGE", "EXIT_NOT_FOUND", "EXIT_NO_SOT"):
        assert hasattr(pb_cli, attr)
