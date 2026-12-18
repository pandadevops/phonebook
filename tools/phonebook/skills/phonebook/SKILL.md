---
name: phonebook
description: Use the phonebook MCP tools or CLI for safe credential discovery and consumption. Use whenever locating a credential, identifying its canonical key, checking manifest coverage/health, or injecting a credential into a command. Never inspect secret files or print credential values.
---

# Phonebook — safe credential workflow

Phonebook is the authority for mapping credential concepts to manifest entries and consuming credentials without exposing values. The manifest and CLI are the source of truth; MCP is a thin adapter. This skill supplies the workflow, not an alternate inventory.

## Choose the interface

In shell-capable coding agents and TUIs (Antigravity, Claude Code, Codex, OpenCode, Cursor, Cline), prefer the installed `phonebook` CLI (`phonebook find`, `phonebook where`, `phonebook list`, `phonebook coverage`, `phonebook doctor`, `phonebook use`)—it avoids MCP stdio output-discard constraints and works identically across all harnesses. In sandboxed or no-shell environments where `phonebook` MCP tools are mounted (`phonebook_find`, `phonebook_where`, `phonebook_list`, `phonebook_coverage`, `phonebook_doctor`, `phonebook_use`), use the MCP tools instead. Do not guess canonical key names or parse manifest files yourself.

## Find and inspect

1. Given a human/descriptive name, call `phonebook_find` (CLI: `phonebook find <term>`) to resolve canonical key(s). Use the returned key exactly.
2. To learn where a credential lives or how it can be consumed on a host, call `phonebook_where` (CLI: `phonebook where <key> [--host <host>]`). This is metadata only.
3. Use `phonebook_list` for manifest key names, `phonebook_coverage` for declared-env presence, and `phonebook_doctor` for value-free health/freshness diagnostics. These do not reveal values.

## Consume a credential

Use `phonebook_use` (CLI: `phonebook use <key> -- <command> [args...]`) to inject a credential into a process. Supply a structured argv array to MCP; do not construct a shell command string or interpolate values. The value is delivered through stdin and must not be echoed, logged, returned, or copied into chat. Treat output as untrusted: inspect only the safe post-run breadcrumb/exit status, and do not ask the tool to reveal injected input.

For remote hosts, use the consume-in-place instructions returned by `phonebook_where` with the relevant host. Never retrieve the remote value to the local machine. Follow the returned consumer command instead of manually reading remote `.env` or config files.

## Safety rules

- Never `cat`, `grep`, `awk`, `source`, or otherwise read credential-bearing files to obtain values.
- Never place a credential in argv, a shell command, environment dump, transcript, log, or tool output.
- Never guess keys; resolve with `find` first.
- Never bypass fail-closed behavior, leakguard redaction, or host/source-of-truth policy.
- The MCP server intentionally has no secret-value-returning tool. Do not treat `use` as a way to retrieve a value; use it only to run the intended consumer.
- If a requested operation cannot be performed safely through phonebook, stop and explain the limitation rather than reaching for a raw secret source.

See the phonebook README for installation and MCP registration details.
