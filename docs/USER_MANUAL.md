# Phonebook & Secret-Rotator User Manual

This manual covers day-to-day setup, AI agent MCP integration, safe credential consumption, lifecycle rotation, and troubleshooting for both human operators and autonomous coding agents.

---

## 1. Core Concepts

1. **`secrets-manifest.yaml` (Metadata Authority):** Declares every credential's canonical `name`, `owner`, `classification`, `provider`, ordered `consumers[]`, `locations[]`, and `rotation` cadence. Contains **zero secret values**.
2. **`PHONEBOOK.md` (Derived Human/Agent Index):** Auto-rendered Markdown summary of `secrets-manifest.yaml` (`secret-rotate audit regen-phonebook`), scrubbed by `leakguard.redact`. Never hand-edit it.
3. **Source of Truth (`locations[]`):** Where `phonebook use` reads the live secret locally (currently `rbw` for Bitwarden/Vaultwarden or `sops` for age-encrypted YAML).
4. **Value-Free Execution Boundary:** Agents discover keys via `find`/`where` and execute consumers via `use` (stdin injection). Neither the agent prompt, shell `argv`, transcript, nor MCP response ever sees the credential string.

---

## 2. First-Time Setup (Standalone / External User)

### Step 1: Install the Toolchain

```bash
git clone <repo-url> ~/phonebook
cd ~/phonebook
bash scripts/install-phonebook.sh
```

Confirm `~/.local/bin` is on your `PATH`:

```bash
which phonebook phonebook-mcp secret-rotate
```

### Step 2: Create Your XDG Configuration Directory

If you are not running inside a repository that keeps `secrets-manifest.yaml` at its root, store (or symlink) your manifest in `~/.config/phonebook/`:

```bash
mkdir -p ~/.config/phonebook
```

Minimal starter `~/.config/phonebook/secrets-manifest.yaml`:

```yaml
schema_version: 2
secrets:
  - name: demo-service-token
    owner: secops
    classification: api
    provider:
      kind: generate
      key_name: demo-service-token
      generate_recipe: alphanum
      length: 32
    locations:
      - host: mac
        format: rbw
        role: source_of_truth
        vault_item: demo-service-token
    consumers:
      - kind: vw_entry
        vw_item_name: demo-service-token
      - kind: rotation_log
        log_path: rotation-events.md
    rotation:
      cadence_days: 90
```

Render the companion `PHONEBOOK.md` index and verify health:

```bash
secret-rotate audit regen-phonebook --manifest ~/.config/phonebook/secrets-manifest.yaml
ln -sf "$(pwd)/docs/security/PHONEBOOK.md" ~/.config/phonebook/PHONEBOOK.md 2>/dev/null || true
phonebook doctor
```

---

## 3. Connecting AI Agents (CLI-First + Optional `phonebook-mcp`)

For shell-capable coding TUIs (Antigravity, Claude Code, Codex, OpenCode), install the bundled `SKILL.md` definitions (`phonebook integrate --target all`) and prefer the `phonebook` CLI (`--json` for metadata discovery, `phonebook use <key> -- <cmd>` for stdin injection). Use the optional `phonebook-mcp` server (`phonebook-sec[mcp]`) for sandboxed/no-shell agents or zero-output side-effect commands (`phonebook_use`).

### Client Configuration Matrix

| Client | Config File | Transport Key | Notes |
|---|---|---|---|
| **Google Antigravity (Agy)** | `~/.gemini/config/mcp_config.json` | `mcpServers.phonebook.command` (string) | Use absolute path to `phonebook-mcp` + `args: []`, or `--http` URL `http://127.0.0.1:8765/mcp` |
| **Claude Code** | `~/.claude.json` or `.mcp.json` | `mcpServers.phonebook.command` (string) | `"type": "stdio"`, absolute path recommended |
| **Codex** | `~/.codex/config.toml` | `[mcp_servers.phonebook]` | `command = "/path/to/phonebook-mcp"`, `args = []` |
| **OpenCode** | `~/.config/opencode/opencode.json` | `mcp.phonebook.command` (array) | `"type": "local"`, `command: ["/path/to/phonebook-mcp"]` |

### Choosing Between Stdio and Streamable HTTP (`--http`)

- **Stdio (default):** Simplest setup; each agent client spawns its own `phonebook-mcp` subprocess. Best for single-workspace sessions.
- **Streamable HTTP (`phonebook-mcp --http`):** Runs one persistent local server on `127.0.0.1:8765` (`/mcp`). Eliminates per-worktree Python cold-start latency when running many parallel agent worktrees (such as OpenCode, Orca, or Antigravity subagents). Keep bound strictly to `127.0.0.1` — never expose on `0.0.0.0` or untrusted networks.

---

## 4. Safe Credential Consumption Patterns (Avoiding Common Agent Pitfalls)

Historical telemetry across 79,000+ agent invocations highlights three common mistakes and their clean solutions:

### Pitfall 1: Calling MCP `phonebook_use` When You Need Command Output
- **Why it happens:** Under MCP stdio, `phonebook_use` discards child `stdout`/`stderr` to prevent JSON-RPC stream corruption and value leaks, returning only `{ok, injected, program, exit}`.
- **Right pattern:** Use MCP `phonebook_find` to get the exact key, then run CLI `phonebook use <key> -- <program> ...` when the child emits non-secret structured responses you must inspect.

### Pitfall 2: Fragile Inline Shell Quoting (`sh -c 'TOKEN=$(cat)...'`)
- **Why it happens:** Multi-line `sh -c` or `python3 -c` strings inside agent tool calls frequently suffer quote-escaping `SyntaxError`s or block waiting on stdin if a subshell leaves fd 0 open.
- **Right pattern:** Pass flags that read stdin directly (`curl --config -`, `glab auth login --stdin`, `docker login --password-stdin`, or a dedicated script taking `--key-stdin` via `sys.stdin.readline().strip()`):
  ```bash
  # Dedicated script reading sys.stdin.readline().strip():
  phonebook use <canonical-key> -- python3 scripts/my_client.py --key-stdin --action status

  # curl header via stdin without putting the token in argv or shell variables:
  phonebook use <canonical-key> -- python3 -c '
  import sys, urllib.request
  tok = sys.stdin.read().strip()
  req = urllib.request.Request("https://api.example.com/v1/health", headers={"Authorization": f"Bearer {tok}"})
  print(urllib.request.urlopen(req, timeout=15).status)
  '
  ```

### Pitfall 3: Consuming Remote Host Secrets Over SSH
- **Never** pull a remote `.env` secret back to your workstation. Ask `phonebook where <key> --host <alias>` (or MCP `phonebook_where(name, host)`) and execute the emitted consume-in-place SSH command so the variable stays inside the remote process memory.

---

## 5. Supervised Credential Lifecycle (`secret-rotate`)

1. **Pre-flight check (read-only):**
   ```bash
   secret-rotate show <name> --manifest PATH
   secret-rotate audit blast-radius <name> --manifest PATH
   secret-rotate rotate <name> --dry-run --manifest PATH
   ```
2. **First issuance (`generate` provider only):**
   ```bash
   secret-rotate mint <name> --manifest PATH
   ```
3. **Authorized rotation:**
   ```bash
   secret-rotate rotate <name> --manifest PATH
   secret-rotate audit regen-phonebook --manifest PATH
   ```
4. **Post-rotation drift verification (where supported, e.g. GitLab CI vars):**
   ```bash
   secret-rotate drift-check <name> --manifest PATH
   ```

---

## 6. Troubleshooting Quick Reference

| Symptom / Exit Code | Cause | Fix |
|---|---|---|
| `exit 4` (`not in manifest`) | Guessed key name or wrong manifest resolved | Run `phonebook find <term>` and `phonebook doctor` to check resolved manifest path |
| `exit 5` (`no source_of_truth on Mac`) | Entry lacks `locations[]` with `host: mac`, `role: source_of_truth`, `format: rbw\|sops` | Capture into vault/SOPS and run `secret-rotate audit backfill-locations --apply` or add `locations[]` |
| `exit 6` (`xtrace detected`) | `set -x` / `SHELLOPTS=xtrace` or custom `PS4` active | Disable shell tracing (`set +x`, unset `PS4`) before invoking `phonebook use` |
| `exit 7` (`PHONEBOOK.md is older than secrets-manifest.yaml`) | Manifest edited without regenerating `PHONEBOOK.md` | Run `secret-rotate audit regen-phonebook --manifest PATH` |
| `rbw get did not finish within 30s` | `rbw` agent is locked (cannot prompt interactively under MCP) | Run `rbw unlock` in an interactive terminal (`rbw unlocked` to check) |
| `[phonebook] resolved tools are source-stripped; falling back...` | Resolver shim checked an empty `vendor/phonebook` directory before falling back to `~/phonebook/tools` | Harmless stderr notice; set `PHONEBOOK_WRITE_SHIM=0` on standalone hosts or populate/repoint `PHONEBOOK_TOOLS` |
| `secret-rotate` cannot find manifest | Invoked outside manifest repo without `--manifest` | Pass `--manifest /path/to/secrets-manifest.yaml` *after* the subcommand |
