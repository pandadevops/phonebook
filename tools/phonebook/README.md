# phonebook

Value-free credential index and helper CLI. The CLI supports explicit manifest and phonebook-document paths, and can be installed from a source checkout on macOS or Linux with Python 3.11+.

## MCP server (`phonebook-mcp`)

`mcp_server.py` is a thin, value-free MCP adapter over these CLI verbs:

| MCP tool | CLI verb | Notes |
|---|---|---|
| `phonebook_find` | `find` | mental name → canonical key(s); synonyms + semantic fallback |
| `phonebook_where` | `where` | locations; `host=` emits consume-in-place recipe |
| `phonebook_list` | `list` | key names, optional `--host` filter |
| `phonebook_coverage` | `coverage` | env-var-vs-manifest scan |
| `phonebook_doctor` | `doctor` | resolution/freshness/SoT-gap health report |
| `phonebook_use` | `use` | runs argv vector with secret on stdin; returns breadcrumb only |

Security invariants (tested in `tests/test_mcp_server.py`):

- no tool returns a secret value; `use` returns `{ok, injected, program, exit}` only;
- all payloads pass `leakguard.redact()` (D5-superset value shapes) and are size-clamped;
- manifest loads drop value-bearing fields (`<VALUE-BEARING-FIELD-DROPPED>`);
- fail-closed: unknown key never dispatches a subprocess; xtrace env refuses;
- argv-array execution only — no shell interpolation.

Run: `phonebook-mcp` (stdio; `--http` for streamable-http on 127.0.0.1:8765).
The installer installs the `mcp` extra and symlinks `~/.local/bin/phonebook-mcp`.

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

## Configuration paths

Pass explicit paths when running a repo-local manifest:

```bash
phonebook --manifest ./secrets-manifest.yaml \
  --phonebook ./docs/security/PHONEBOOK.md list
```

The CLI also accepts `PHONEBOOK_MANIFEST` and `PHONEBOOK_DOC`. Otherwise, when `XDG_CONFIG_HOME` is set, defaults are:

- `$XDG_CONFIG_HOME/phonebook/secrets-manifest.yaml`
- `$XDG_CONFIG_HOME/phonebook/PHONEBOOK.md`

Without XDG configuration, it preserves the existing repo-relative defaults. `--manifest` and `--phonebook` command-line options take precedence over environment variables.

## Resolver shim, staleness warnings, and `doctor` (PAN-1090 hosts)

On hosts with the `~/infra-manager` layout, `scripts/install-phonebook.sh` also writes the `~/.local/bin/phonebook` resolver shim (env-override > cwd-aware worktree > canonical). The shim template of record is the heredoc in that script; the shim resolves paths at call time, so re-run the installer after main-branch updates to refresh it:

```bash
bash "$HOME/phonebook/scripts/install-phonebook.sh"   # full install (venv + shim)
PHONEBOOK_SHIM_ONLY=1 bash "$HOME/phonebook/scripts/install-phonebook.sh"   # shim refresh only (no pip, no network)
```

Two stderr-only safety nets (warnings never fail the command and never print secret material — comparisons use git object IDs, not contents):

- **Stripped-vendor fallback.** If the resolved tools directory has no `phonebook/cli.py` (source-stripped vendor copy or unpopulated submodule), the shim falls back to the standalone source checkout at `$PHONEBOOK_FALLBACK_TOOLS` (default `~/phonebook/tools`) and prints a one-line notice. An explicit `PHONEBOOK_TOOLS` override is never second-guessed.
- **Stale worktree warning.** When the cwd-aware layer selects a worktree's `secrets-manifest.yaml` / `docs/security/PHONEBOOK.md`, the shim compares the file's git blob at that worktree's HEAD with the main checkout's HEAD (`git rev-parse HEAD:<path>` in each) and flags the file as dirty when it differs from its own HEAD (`git hash-object`). Stale copies produce a loud `STALE ... set PHONEBOOK_MANIFEST=<canonical path> to pin` warning; stale worktree *code* makes the shim run the standalone checkout's copy instead (with a notice), so new verbs are never invisible behind an old snapshot.

`phonebook doctor` is a value-free health report: which resolution layer picked the paths in use (shim provenance), freshness of the resolved manifest/doc vs the repo's main worktree (0 = current, uncommitted edits flagged `dirty`), manifest entries with no derivable source_of_truth (derivation rules: `vw_entry`→rbw, `sops`→sops), and whether the `secret-rotate` entry module imports (venv preferred; ok/broken, never a traceback). It reads metadata and git object IDs only — to consume a secret, use `phonebook use` as usual.

## Linux portability scope

The installed package, help, and metadata-only commands such as `list` and `find` can run on Linux with a supplied manifest. This change does **not** make secret retrieval portable: `phonebook use` still requires the existing manifest source-of-truth policy and its configured reader (currently Mac-hosted rbw/SOPS assumptions). It does not install rbw, configure vault access, or enable Linux secret injection. Do not infer that Linux installation alone authorizes or supports retrieval of secrets on that host.
