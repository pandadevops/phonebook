# phonebook

Value-free credential index and helper CLI. The CLI supports explicit manifest and phonebook-document paths, and can be installed from a source checkout on macOS or Linux with Python 3.11+.

## MCP server (agent integration)

`tools/phonebook/mcp_server.py` exposes the CLI verbs as MCP tools so agents
stop re-reading rules/docs each session. Install with the regular installer
(the `mcp` extra is pulled automatically) or with `pip install -e 'tools/phonebook[mcp]'`.

Tools: `phonebook_find`, `phonebook_where`, `phonebook_list`,
`phonebook_coverage`, `phonebook_doctor`, `phonebook_use`. There is
intentionally **no tool that returns a secret value** — `use` returns only the
post-run breadcrumb (program name + exit code), every payload is redacted
through `leakguard` value-shapes, and manifest loading drops value-bearing
fields. The CLI remains the source of truth; the server is a thin adapter.

Two stdio-transport safeguards in `phonebook_use` (regression-tested in
`tools/phonebook/tests/test_stdio_corruption.py`):

- **Child-output isolation:** the spawned command's stdout/stderr are swapped
  to a scratch fd for the duration and discarded. Under stdio transport fd 1
  *is* the MCP JSON-RPC stream; letting a child (docker pull progress, curl
  bodies, tracebacks) write there corrupts the protocol and the client sees
  the server as hung/crashed. Output-producing commands belong on the CLI
  path (`phonebook use <name> -- <cmd>` in a shell).
- **Wall-clock budget:** a non-exiting command is killed (whole process
  group) and the tool returns `exit 3` instead of wedging the server's
  request loop. Default 300s; override with `PHONEBOOK_MCP_USE_TIMEOUT`
  (seconds; `0` disables).

Register with an MCP client (stdio):

```json
{
  "phonebook": {
    "type": "local",
    "command": ["phonebook-mcp"]
  }
}
```

Pin paths per deployment with `--manifest/--doc` or the usual
`PHONEBOOK_MANIFEST`/`PHONEBOOK_DOC` env overrides; resolution matches the CLI
(env override > legacy repo-relative > XDG config).

## Install from a checkout

```bash
bash scripts/install-phonebook.sh
```

The installer creates a dedicated virtual environment under `${XDG_DATA_HOME:-$HOME/.local/share}/phonebook/venv` and links `phonebook` into `${PHONEBOOK_BIN_DIR:-$HOME/.local/bin}`. It does not require a system-wide Python package install, macOS Keychain, or a hard-coded `~/infra-manager` path. Ensure the bin directory is on `PATH`.

To install from a different checkout or use a different Python:

```bash
PHONEBOOK_INSTALL_DIR=/path/to/checkout/tools/phonebook \
PYTHON=python3.12 \
bash /path/to/checkout/scripts/install-phonebook.sh
```

The installed environment currently installs from the local source directory; it is not yet a published package index release. Re-run the installer after switching to a different checkout if the installed command should use that checkout's code.

See [phonebook capability map and delivery gaps](docs/architecture/phonebook-capabilities.md)
for the rotator, leakguard, vault/injection, and SOC 2 evidence roadmap.

## Configuration paths

Pass explicit paths when running a repo-local manifest:

```bash
phonebook --manifest ./secrets-manifest.yaml \
  --phonebook ./docs/security/PHONEBOOK.md list
```

The CLI also accepts `PHONEBOOK_MANIFEST` and `PHONEBOOK_DOC`. `--manifest` and `--phonebook` take precedence over both.

When neither is given, each path resolves independently:

1. `PHONEBOOK_MANIFEST` / `PHONEBOOK_DOC`, if set
2. the legacy repo-relative path (`secrets-manifest.yaml`, `docs/security/PHONEBOOK.md`) if that file exists in the current directory
3. the XDG config location — `$XDG_CONFIG_HOME/phonebook/`, or `~/.config/phonebook/` when `XDG_CONFIG_HOME` is unset

Step 2 keeps existing repo-based usage working unchanged. Step 3 means an installed copy works outside a checkout, and does not require `XDG_CONFIG_HOME` to be exported in a login shell.

## Linux portability scope

The installed package, help, and metadata-only commands such as `list` and `find` can run on Linux with a supplied manifest. This change does **not** make secret retrieval portable: `phonebook use` still requires the existing manifest source-of-truth policy and its configured reader (currently Mac-hosted rbw/SOPS assumptions). It does not install rbw, configure vault access, or enable Linux secret injection. Do not infer that Linux installation alone authorizes or supports retrieval of secrets on that host.
