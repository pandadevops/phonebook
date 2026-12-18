# phonebook

Value-free credential index, controlled secret-injection CLI/MCP server, redaction foundation, and supervised credential rotation engine for AI-assisted and operator-driven workflows.

The core security invariant across the entire repository is **zero value exposure**: no metadata lookup, MCP tool, error path, audit report, or state file is permitted to return or persist raw secret values.

---

## Repository Architecture

This repository ships three layered Python packages in strict dependency order (`leakguard` → `phonebook` → `secret-rotator`):

```text
┌───────────────────────────────────────────────────────────────────────────┐
│  tools/rotator  (package: secret-rotator · CLI: secret-rotate)            │
│  Supervised lifecycle: mint, rotate, distribute, verify, revoke, audit    │
│  Imports: phonebook + leakguard                                           │
└─────────────────────────────────────┬─────────────────────────────────────┘
                                      │
                                      ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  tools/phonebook  (package: phonebook · CLIs: phonebook, phonebook-mcp)   │
│  Canonical credential discovery, consume-in-place recipes, stdin use,     │
│  doctor diagnostics, and thin value-free MCP adapter (stdio + HTTP)       │
│  Imports: leakguard                                                       │
└─────────────────────────────────────┬─────────────────────────────────────┘
                                      │
                                      ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  tools/leakguard  (package: leakguard · stdlib only)                      │
│  Canonical output redaction (redact.py) and placeholder-aware,            │
│  value-free credential-shape detection (credential_shapes.py)             │
└───────────────────────────────────────────────────────────────────────────┘
```

| Package | Directory | Console Entry Points | Documentation |
|---|---|---|---|
| `leakguard` | `tools/leakguard/` | *(library)* | [`tools/leakguard/README.md`](tools/leakguard/README.md) |
| `phonebook` | `tools/phonebook/` | `phonebook`, `phonebook-mcp` | [`tools/phonebook/README.md`](tools/phonebook/README.md) |
| `secret-rotator` | `tools/rotator/` | `secret-rotate` | [`tools/rotator/README.md`](tools/rotator/README.md) |

Additional guides:
- **Operator & Agent Manual:** [`docs/USER_MANUAL.md`](docs/USER_MANUAL.md)
- **Manifest Schema & IDE Autocomplete:** [`docs/MANIFEST_SCHEMA.md`](docs/MANIFEST_SCHEMA.md) · [`schemas/secrets-manifest.schema.json`](schemas/secrets-manifest.schema.json)
- **Starter Manifest Examples:** [`examples/`](examples/) (`solo-dev-vaultwarden.yaml`, `team-sops-ci.yaml`, `multi-host-reconciler.yaml`)
- **Security Policy & Threat Model:** [`SECURITY.md`](SECURITY.md)
- **Contributing & Changelog:** [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CHANGELOG.md`](CHANGELOG.md)
- **Capability Map & Delivery Roadmap:** [`docs/architecture/phonebook-capabilities.md`](docs/architecture/phonebook-capabilities.md)
- **Monorepo Extraction Record:** [`docs/architecture/migration-plan.md`](docs/architecture/migration-plan.md)
- **Headless Linux / Raspberry Pi Install:** [`docs/operations/pi5-install.md`](docs/operations/pi5-install.md)

---

## Quickstart Installation

Requires **Python 3.11+** on macOS or Linux.

```bash
git clone <repo-url> ~/phonebook
cd ~/phonebook
bash scripts/install-phonebook.sh
```

The installer builds a dedicated virtual environment at `${XDG_DATA_HOME:-~/.local/share}/phonebook/venv`, installs `leakguard`, `phonebook`, `secret-rotator`, and `mcp>=1.8,<2` in dependency order, and exposes `phonebook`, `phonebook-mcp`, and `secret-rotate` in `${PHONEBOOK_BIN_DIR:-~/.local/bin}`.

Ensure `~/.local/bin` is on `PATH`, initialize or symlink your manifest under `~/.config/phonebook/`, and verify health:

```bash
phonebook doctor
secret-rotate schema-version --manifest ~/.config/phonebook/secrets-manifest.yaml
```

> **Note:** Sibling packages (`leakguard`, `phonebook`, `secret-rotator`) are not yet published on PyPI. Always install via `scripts/install-phonebook.sh` (or install `tools/leakguard`, `tools/phonebook`, and `tools/rotator` in that exact order). Re-run `bash scripts/install-phonebook.sh` after pulling updates so the installed virtualenv stays synchronized with repository commits.

---

## MCP Server (`phonebook-mcp`)

`tools/phonebook/mcp_server.py` exposes the CLI verbs as value-free Model Context Protocol tools so coding agents can resolve canonical keys, inspect host recipes, check health, and invoke stdin-injected commands without inspecting secret-bearing files.

### Exposed MCP Tools

| Tool | Purpose | Value Exposure |
|---|---|---|
| `phonebook_find` | Resolve an informal/mental name to canonical manifest key(s) | None (metadata only) |
| `phonebook_where` | Show storage locations or emit a remote consume-in-place recipe (`host=`) | None (metadata/template) |
| `phonebook_list` | List manifest key names (optional `host` filter) | None (names + hosts) |
| `phonebook_coverage` | Check which manifest-declared environment variables are set | None (presence booleans) |
| `phonebook_doctor` | Report path provenance, manifest freshness, SoT gaps, toolchain health | None (paths + git blob IDs) |
| `phonebook_use` | Inject credential on child `stdin` via structured `command` argv array | None (`{ok, injected, program, exit}`) |

There is **intentionally no tool that returns a secret value** and **no MCP tool that mutates/rotates credentials**.

### Stdio Transport Safeguards

1. **Child FD Isolation:** Under MCP stdio transport, `fd 1` is the JSON-RPC protocol stream. `phonebook_use` redirects child `stdout`/`stderr` to a temporary file descriptor and discards the bytes so subprocess output can never corrupt the JSON-RPC stream or leak values into agent context. Commands whose stdout must be parsed belong on the CLI path (`phonebook use <name> -- <cmd>`).
2. **Process-Group Timeout:** Spawned commands run in a dedicated session/process group with a wall-clock timeout (`PHONEBOOK_MCP_USE_TIMEOUT`, default `300` seconds) so hung children are terminated cleanly (`exit 3`) rather than wedging the MCP request loop.
3. **Output Redaction:** Every emitted MCP text payload and error string passes through `leakguard.redact()` and is size-clamped (`200 KB`).

### Registering `phonebook-mcp` Across Agent Clients

Use the absolute binary path (`~/.local/bin/phonebook-mcp` expanded for your user) so GUI/daemon hosts that do not inherit interactive shell `PATH` connect reliably. Pin `PHONEBOOK_MANIFEST` and `PHONEBOOK_DOC` explicitly if `~/.config/phonebook/` is not populated.

#### Google Antigravity (`~/.gemini/config/mcp_config.json`)

```json
{
  "mcpServers": {
    "phonebook": {
      "command": "/Users/YOUR_USER/.local/bin/phonebook-mcp",
      "args": [],
      "disabled": false,
      "env": {
        "PHONEBOOK_MANIFEST": "/Users/YOUR_USER/.config/phonebook/secrets-manifest.yaml",
        "PHONEBOOK_DOC": "/Users/YOUR_USER/.config/phonebook/PHONEBOOK.md"
      }
    }
  }
}
```

Or run `phonebook-mcp --http` as a local background service (`launchd` / `systemd`) and connect Antigravity via Streamable HTTP (`"url": "http://127.0.0.1:8765/mcp"`).

#### Claude Code (`~/.claude.json` or repo `.mcp.json`)

```json
{
  "mcpServers": {
    "phonebook": {
      "type": "stdio",
      "command": "/Users/YOUR_USER/.local/bin/phonebook-mcp",
      "args": [],
      "env": {}
    }
  }
}
```

#### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.phonebook]
command = "/Users/YOUR_USER/.local/bin/phonebook-mcp"
args = []
```

#### OpenCode (`~/.config/opencode/opencode.json`)

```json
{
  "mcp": {
    "phonebook": {
      "type": "local",
      "command": ["/Users/YOUR_USER/.local/bin/phonebook-mcp"],
      "environment": {
        "PHONEBOOK_MANIFEST": "/Users/YOUR_USER/.config/phonebook/secrets-manifest.yaml",
        "PHONEBOOK_DOC": "/Users/YOUR_USER/.config/phonebook/PHONEBOOK.md"
      }
    }
  }
}
```

---

## Configuration Path Resolution

`phonebook`, `phonebook-mcp`, and `secret-rotate` all resolve manifest paths in this order:

1. **CLI flags:** `--manifest PATH` (accepted both on the root command and on `secret-rotate` subcommands)
2. **Environment variables:** `PHONEBOOK_MANIFEST` / `PHONEBOOK_DOC`
3. **Repo-local paths:** `./secrets-manifest.yaml` (with upward walk from `cwd` in `secret-rotate`) and `./docs/security/PHONEBOOK.md`
4. **XDG config fallback:** `${XDG_CONFIG_HOME:-~/.config}/phonebook/secrets-manifest.yaml` and `PHONEBOOK.md`

---

## Platform & Portability Scope

- **Cross-platform (macOS, Linux glibc/musl, and Windows WSL2):** `leakguard`, `phonebook` (`--json`, `hook`, `integrate`, `reconcile`), `phonebook-mcp`, and `secret-rotate` run anywhere with Python 3.11+ and a valid manifest, with DrvFs lock fallbacks and CRLF stdin sanitization on WSL2.
- **Secret injection (`phonebook use`) & live rotation:** Require the configured source-of-truth reader (`rbw` unlocked Bitwarden/Vaultwarden agent, `sops` + `age` key, or an installed `phonebook.backends` plugin) on the host matching a `role: source_of_truth` entry in `locations[]` (`PHONEBOOK_LOCAL_HOST` or local hostname slug).

---

## Bundled Agent Skills

Ready-to-install `SKILL.md` definitions live inside the repository:
- `tools/phonebook/skills/phonebook/SKILL.md` — discovery and safe stdin consumption workflow
- `tools/rotator/skills/rotator/SKILL.md` — supervised credential rotation, readiness audit, and recovery workflow

---

## License

Licensed under the **Apache License, Version 2.0** ([`LICENSE`](LICENSE)). Redistributions and forks must retain [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) (including Section 6 trademark protections). Contributions are governed by Section 5 of the Apache License, Version 2.0.
