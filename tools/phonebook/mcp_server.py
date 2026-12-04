"""Value-free MCP server over the phonebook CLI verbs (PAN-762 lineage).

Thin adapter — the Python phonebook CLI remains the single source of truth
for manifest policy and lookup. This server:

- re-runs the same ``resolve``/``readers`` code the CLI uses (in-process,
  argv-array only; no shell interpolation anywhere);
- never returns secret values from any tool — ``use`` returns only the
  post-run breadcrumb (program name + exit code), exactly like the CLI;
- redacts every text payload through ``leakguard.redact`` (D5-superset
  value shapes) before it crosses the wire, including tool errors;
- fails closed: no silent fallbacks, no value echo on error paths.

Manifest/doc paths resolve exactly like the CLI (env override > legacy
repo-relative > XDG config), so operator pinning via
PHONEBOOK_MANIFEST/PHONEBOOK_DOC applies here too.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from phonebook import resolve
from phonebook.cli import (
    EXIT_NOT_FOUND,
    EXIT_OK,
    _check_startup_mtime,
    _check_xtrace,
    _default_config_path,
    ALLOWED_VERBS,
)
from leakguard.redact import redact

MANIFEST_KEYS = ("location", "location_path", "path", "sops_path", "vault_item")
VALUE_KEYS = ("value", "secret", "password", "token", "key_material")
MAX_TEXT = 200_000  # hard cap on any emitted payload, pre-redaction


def _clean(text: str) -> str:
    """Redact value shapes, clamp size. Every emitted payload passes here."""
    scrubbed = redact(str(text)[:MAX_TEXT])
    return scrubbed[:MAX_TEXT]


def _run_cli_verb(*verb_argv: str) -> str:
    """Run a phonebook CLI verb in-process, capture its stdout+stderr.

    Real CLI code path (same parser, same cmd_* functions, same exit codes).
    argv array only — no shell anywhere. Returns combined output for
    redaction; stdout and stderr are labeled so an agent can tell them apart.
    """
    import contextlib
    import io
    from phonebook.cli import main as cli_main

    old_argv = sys.argv
    sys.argv = ["phonebook", *verb_argv]
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli_main(verb_argv)
            except SystemExit as e:  # argparse exits on bad usage
                rc = e.code if isinstance(e.code, int) else EXIT_USAGE
    finally:
        sys.argv = old_argv
    parts = []
    if out.getvalue():
        parts.append(out.getvalue().rstrip("\n"))
    if err.getvalue():
        parts.append("[stderr] " + err.getvalue().rstrip("\n"))
    parts.append(f"[exit {rc}]")
    return "\n".join(parts)


def _dispatch(verb_argv: list[str], timeout: float | None = None) -> int:
    """Dispatch a verb directly (no global-flag re-parse) — used by `use`."""
    from phonebook.cli import EXIT_USAGE

    verb, *rest = verb_argv
    manifest = _default_path_manifest()
    if verb == "use":
        cmd_start = rest.index("--") + 1 if "--" in rest else 1
        return resolve.cmd_use(manifest, rest[0], rest[cmd_start:], timeout=timeout)
    return EXIT_USAGE


def _default_path_manifest() -> Path:
    return _default_config_path("PHONEBOOK_MANIFEST", "secrets-manifest.yaml",
                                "secrets-manifest.yaml")


def _use_timeout() -> float | None:
    """Budget for the child command spawned by `phonebook_use`.

    A command that never exits (curl without --max-time, docker compose up,
    a watcher) previously blocked the server's request loop forever — the
    session saw phonebook as hung. Default 300s; set
    PHONEBOOK_MCP_USE_TIMEOUT to override, or 0 to disable (not advised
    under stdio transport).
    """
    raw = os.environ.get("PHONEBOOK_MCP_USE_TIMEOUT", "300")
    try:
        val = float(raw)
    except ValueError:
        val = 300.0
    return None if val <= 0 else val


class _ChildFDRedirect:
    """fd-level swap of stdout/stderr for the duration of a child spawn.

    Why: under stdio transport, fd 1 is the MCP JSON-RPC protocol stream.
    Every command run via `use` inherits fd 1/fd 2 (readers.py spawns with
    only stdin redirected), so its output — docker pull progress lines
    ("registry.iad", "alpine"), curl bodies, df listings, Python tracebacks —
    is injected straight into the protocol stream. The client then fails
    with "Invalid MCP stdio message from phonebook: SyntaxError: JSON Parse
    error" (752 occurrences in OpenCode logs Oct–Dec 2026), desyncs, and the
    session sees phonebook as hung or crashed.

    This swaps fd 1/fd 2 to a temp file for the duration and discards the
    captured bytes. Discard is deliberate: the tool contract is breadcrumb-
    only (program + exit code), and an unredacted capture on disk would be a
    leak surface the tool cannot verify. Command output belongs to the CLI
    path (`phonebook use ... -- cmd` in a shell), where fd 1 is the shell's.
    """

    def __enter__(self) -> "_ChildFDRedirect":
        import tempfile

        sys.stdout.flush()
        sys.stderr.flush()
        self._saved_out = os.dup(1)
        self._saved_err = os.dup(2)
        self._tmp = tempfile.TemporaryFile()
        os.dup2(self._tmp.fileno(), 1)
        os.dup2(self._tmp.fileno(), 2)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        sys.stdout.flush()
        sys.stderr.flush()
        os.dup2(self._saved_out, 1)
        os.dup2(self._saved_err, 2)
        os.close(self._saved_out)
        os.close(self._saved_err)
        self._tmp.close()  # captured bytes are never read back


def _meta_only(entry: dict) -> dict:
    """Strip any field whose key looks value-bearing, keep metadata."""
    return {
        k: v for k, v in entry.items()
        if not any(marker in k.lower() for marker in VALUE_KEYS)
    }


def _load_secrets(manifest_path: Path) -> list[dict]:
    """Value-free manifest load: locations/consumers metadata only.

    Mirrors resolve._load_secrets but never carries value-shaped fields
    across the boundary — a malformed entry that smuggles a value into a
    metadata field is dropped loudly rather than passed through.
    """
    import yaml

    with open(manifest_path) as f:
        data = yaml.safe_load(f) or {}
    secrets = []
    for entry in data.get("secrets", []):
        cleaned: dict = {}
        for k, v in entry.items():
            if k in ("locations", "consumers"):
                cleaned[k] = [_meta_only(loc) for loc in (v or [])]
            elif k in VALUE_KEYS:
                cleaned[k] = "<VALUE-BEARING-FIELD-DROPPED>"
            else:
                cleaned[k] = v
        secrets.append(cleaned)
    return secrets


# ------------------------------------------------------------------ server

mcp = FastMCP(
    "phonebook",
    instructions=(
        "Value-free credential index. Use phonebook_find FIRST to map a mental "
        "name to canonical key(s) — never guess key names. Use phonebook_where "
        "to learn where a credential lives and how to consume it on a given "
        "host (remote hosts: consume in place, never copy the value). "
        "phonebook_use runs your command with the credential injected via "
        "stdin — the value never appears in argv, stdout, stderr, or this "
        "conversation. There is intentionally NO tool that returns a secret "
        "value. That is the security model, not a limitation."
    ),
)


@mcp.tool()
def phonebook_find(term: str) -> str:
    """Map a mental/descriptive name to canonical phonebook key(s). Value-free.

    Runs the full CLI find path (deterministic synonyms + live semantic
    fallback) in-process and returns its stdout, redacted.

    Args:
        term: informal name, e.g. "linear", "staging db", "telegram bot token".
    """
    return _clean(_run_cli_verb("find", term))


@mcp.tool()
def phonebook_where(name: str, host: str | None = None) -> str:
    """Where a credential lives and how to consume it — metadata only, no values.

    Without host: emits host=/format=/role= rows for every location.
    With host: emits a leak-free consume-in-place incantation (remote values
    stay on the remote, loaded in-process).

    Args:
        name: canonical phonebook key (phonebook_find if unsure).
        host: optional target host for a consume-in-place recipe.
    """
    argv = ["where", name]
    if host:
        argv += ["--host", host]
    return _clean(_run_cli_verb(*argv))


@mcp.tool()
def phonebook_list(host: str | None = None) -> str:
    """List all manifest key names (optionally filtered by host). Value-free.

    Args:
        host: optional host filter, e.g. "mac", "pi5", "atlas".
    """
    argv = ["list"]
    if host:
        argv += ["--host", host]
    return _clean(_run_cli_verb(*argv))


@mcp.tool()
def phonebook_coverage() -> str:
    """Env-var-vs-manifest scan: which declared env vars are set/present. Value-free."""
    return _clean(_run_cli_verb("coverage"))


@mcp.tool()
def phonebook_doctor() -> str:
    """Value-free health report: resolution layer, manifest freshness vs main
    checkout, source-of-truth gaps, toolchain import check. Run this when
    lookups behave oddly before assuming the credential is wrong."""
    return _clean(_run_cli_verb("doctor"))


@mcp.tool()
def phonebook_use(name: str, command: list[str]) -> dict:
    """Run a command with the named credential injected via stdin. FAIL-CLOSED
    by design: the value NEVER appears in argv, stdout, stderr, or tool output.

    Returns only the post-run breadcrumb (program name + exit code), exactly
    like the CLI. Command runs via argv array (no shell). If the credential
    has no Mac source-of-truth (rbw|sops), the call fails loudly. The child
    command's own stdout/stderr are captured to a scratch file and DISCARDED
    (value-free contract; under stdio transport they would otherwise corrupt
    the MCP protocol stream). Under the hood the child gets a wall-clock
    budget (PHONEBOOK_MCP_USE_TIMEOUT, default 300s) so a non-exiting command
    is killed instead of wedging the server.

    Args:
        name: canonical phonebook key.
        command: argv vector, e.g. ["curl", "-s", "https://example.com"].
    """
    guard = _check_xtrace()
    if guard != EXIT_OK:
        return {"ok": False, "error": _clean("xtrace-like tracing detected; refusing")}
    manifest = _default_path_manifest()
    doc = _default_config_path("PHONEBOOK_DOC", "PHONEBOOK.md",
                               "docs/security/PHONEBOOK.md")
    stale = _check_startup_mtime(manifest, doc, "use")
    if stale != EXIT_OK:
        return {"ok": False,
                "error": _clean("PHONEBOOK.md older than manifest — regen first")}
    if not command:
        return {"ok": False, "error": "empty command vector"}

    secrets = _load_secrets(manifest)
    if next((s for s in secrets if s.get("name") == name), None) is None:
        return {"ok": False,
                "error": _clean(f"'{name}' not in manifest — try phonebook_find('{name}')")}

    try:
        with _ChildFDRedirect():
            rc = _dispatch(["use", name, "--", *command], timeout=_use_timeout())
    except Exception as exc:  # noqa: BLE001 — fail closed, redacted, no value echo
        return {"ok": False, "error": _clean(f"{type(exc).__name__}: {exc}")}
    return {
        "ok": rc == EXIT_OK,
        "injected": _clean(name),
        "program": _clean(command[0]),
        "exit": rc,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phonebook-mcp",
                                 description="Value-free phonebook MCP server (stdio)")
    ap.add_argument("--manifest", type=Path, default=None)
    ap.add_argument("--doc", type=Path, default=None)
    ap.add_argument("--http", action="store_true",
                    help="serve streamable-http on 127.0.0.1:8765 instead of stdio")
    args = ap.parse_args(argv)
    if args.manifest:
        os.environ["PHONEBOOK_MANIFEST"] = str(args.manifest)
    if args.doc:
        os.environ["PHONEBOOK_DOC"] = str(args.doc)
    mcp.run(transport="stdio" if not args.http else "streamable-http")
    return 0


if __name__ == "__main__":
    sys.exit(main())
