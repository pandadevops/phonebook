# phonebook (`tools/phonebook`)

Value-free credential discovery CLI (`phonebook`) and Model Context Protocol adapter (`phonebook-mcp`).

Depends only on `pyyaml`, `pydantic>=2`, and sibling package `leakguard` (plus `mcp>=1.8,<2` for the `mcp` extra).

---

## Security Model & Verb Allowlist

`phonebook` enforces a strict verb allowlist (`ALLOWED_VERBS`):
- Allowed: `find`, `where`, `list`, `coverage`, `doctor`, `use`
- Explicitly rejected (`REJECTED_VERBS`): `show`, `get`, `cat`, `dump`, `print`, `export`, `fetch`, `read`

No command or MCP tool returns raw secret material:
- Lookup commands read only `secrets-manifest.yaml` metadata (value-bearing keys are stripped on load in `mcp_server.py`).
- `use` pipes the secret directly from the configured local source-of-truth reader (`rbw` or `sops`) into the child process's `stdin` using an `argv` vector (no shell interpolation) and emits only a value-free stderr breadcrumb (`[phonebook] injected '<name>' via stdin into: <program>`).
- Shell trace protection refuses execution (`exit 6`) whenever `SHELLOPTS` contains `xtrace` or `PS4` is non-default.
- Freshness guard checks `PHONEBOOK.md` mtime against `secrets-manifest.yaml` (with a 2-second git-checkout grace window) and fails closed on `use` (`exit 7`) if the rendered index is stale.

---

## CLI Reference & Exit Codes

```bash
# Resolve an informal/mental description to canonical manifest key(s)
phonebook find "gitlab pat"

# Inspect storage locations or emit a remote consume-in-place SSH incantation
phonebook where <canonical-key>
phonebook where <canonical-key> --host <host-or-alias>

# List all canonical keys (optionally filtered by host)
phonebook list [--host <host>]

# Compare manifest-declared env_var locations against the current environment
phonebook coverage

# Value-free diagnostics: resolution layer, git blob freshness, SoT gaps, rotator import
phonebook doctor

# Run a consumer process with the secret delivered on stdin
phonebook use <canonical-key> -- <program> [args...]
```

### Exit Code Contract

| Code | Constant | Meaning |
|---|---|---|
| `0` | `EXIT_OK` | Command succeeded (or child process exited `0` under `use`) |
| `2` | `EXIT_USAGE` | Invalid verb, flag, or missing `-- <cmd>` on `use` |
| `3` | `EXIT_GENERIC` | Unsupported in-place consumer kind, reader runtime error, or child timeout |
| `4` | `EXIT_NOT_FOUND` | Secret name or target consumer host not found in manifest |
| `5` | `EXIT_NO_SOT` | Secret has no `role: source_of_truth` with `format: rbw\|sops` on `host: mac` |
| `6` | `EXIT_XTRACE` | Shell tracing (`SHELLOPTS=xtrace` or custom `PS4`) detected; refused |
| `7` | `EXIT_STALE_PHONEBOOK` | `PHONEBOOK.md` older than `secrets-manifest.yaml` during `use`; run `secret-rotate audit regen-phonebook` |

*(When `phonebook use` dispatches a child command, `phonebook` propagates the child's exit code.)*

---

## MCP Server (`phonebook-mcp`)

`mcp_server.py` wraps the exact CLI parser and `resolve` functions in-process so CLI and MCP behavior never diverge.

| MCP Tool | Arguments | CLI Equivalent | Output Contract |
|---|---|---|---|
| `phonebook_find` | `term: str` | `phonebook find <term>` | Redacted text + `[exit N]` |
| `phonebook_where` | `name: str, host: str \| None` | `phonebook where <name> [--host <host>]` | Redacted location rows or consume-in-place recipe |
| `phonebook_list` | `host: str \| None` | `phonebook list [--host <host>]` | Redacted key list |
| `phonebook_coverage` | *(none)* | `phonebook coverage` | Redacted env-coverage summary |
| `phonebook_doctor` | *(none)* | `phonebook doctor` | Redacted health & freshness diagnostics |
| `phonebook_use` | `name: str, command: list[str]` | `phonebook use <name> -- <argv...>` | `{"ok": bool, "injected": name, "program": argv[0], "exit": rc}` |

### Transports & Runtime Options

```bash
# Default: stdio transport (spawned per client session)
phonebook-mcp [--manifest PATH] [--doc PATH]

# Local daemon mode: Streamable HTTP on 127.0.0.1:8765
phonebook-mcp --http [--manifest PATH] [--doc PATH]
```

Environment variables:
- `PHONEBOOK_MANIFEST` — explicit path to `secrets-manifest.yaml`
- `PHONEBOOK_DOC` — explicit path to `PHONEBOOK.md`
- `PHONEBOOK_MCP_USE_TIMEOUT` — wall-clock timeout in seconds for `phonebook_use` child process trees (default `300`; `0` disables)
- `TYPESAFE_PHONEBOOK_FIND` — `live` (default) or `off` to disable optional TypeSafe semantic fallback when deterministic `find` is empty/ambiguous

### Why `phonebook_use` Discards Child Stdout/Stderr

Under MCP stdio transport, file descriptor `1` is the JSON-RPC framing stream. Any stray bytes written by a child process (`curl`, `docker`, stack traces) corrupt the JSON-RPC stream and drop the MCP connection. `_ChildFDRedirect` swaps `fd 1` and `fd 2` to an unlinked temporary file for the duration of the child run and discards the output on exit.

- Use **MCP `phonebook_use`** when you only need a side-effecting command or pass/fail exit code.
- Use **CLI `phonebook use <key> -- <program> ...`** in a shell tool when you need to parse non-secret structured stdout from the child command.

---

## Configuration Paths & Resolver Shim

Default path resolution order (independent for manifest and doc):
1. `--manifest` / `--phonebook` (`--doc` on `phonebook-mcp`)
2. `PHONEBOOK_MANIFEST` / `PHONEBOOK_DOC`
3. `./secrets-manifest.yaml` and `./docs/security/PHONEBOOK.md` if present in `cwd`
4. `${XDG_CONFIG_HOME:-~/.config}/phonebook/{secrets-manifest.yaml,PHONEBOOK.md}`

### Worktree Resolver Shim (`scripts/install-phonebook.sh`)

On hosts with a `~/infra-manager` checkout (or when `PHONEBOOK_WRITE_SHIM=1` is set), `scripts/install-phonebook.sh` installs a call-time bash resolver shim at `~/.local/bin/phonebook` (`env-override > cwd-aware git worktree > canonical main checkout`) and passes provenance env vars (`PHONEBOOK_RESOLVE_LAYER`, `PHONEBOOK_RESOLVED_*`) surfaced by `phonebook doctor`.

Refresh options:
```bash
bash scripts/install-phonebook.sh                       # full venv + console scripts + shim
PHONEBOOK_SHIM_ONLY=1 bash scripts/install-phonebook.sh # refresh shim only (no pip/network)
PHONEBOOK_WRITE_SHIM=0 bash scripts/install-phonebook.sh # portable symlink install (no shim)
```

---

## Platform & Reader Scope

Metadata commands (`find`, `where`, `list`, `coverage`, `doctor`) run on macOS and Linux with Python 3.11+. Secret consumption (`use` / `phonebook_use`) currently requires a manifest `locations[]` entry with `host: mac`, `role: source_of_truth`, and `format: rbw` (unlocked `rbw` agent) or `format: sops` (`sops` binary + `SOPS_AGE_KEY_FILE`).

---

## Tests

```bash
pytest tools/phonebook/tests tools/phonebook/test_baseline_parse.py -v
```
