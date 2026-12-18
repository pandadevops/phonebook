# Changelog

All notable changes to `leakguard`, `phonebook`, and `secret-rotator` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased] — v0.2.0 Roadmap

### Planned
- Unified root `pyproject.toml` packaging for single-command `uv tool install` / `pipx` distribution alongside `skills/` root layout for `npx skills add`.
- Decoupled portable manifest schema (`Location.host` hostname slugs, manifest-configured `host_aliases`, `PHONEBOOK_LOCAL_HOST`) with **Vaultwarden (`rbw`) + SOPS (`age`)** as built-in defaults and entry-point plugin hooks for external secret/state backends.
- Structured `--json` output across read/planning CLI verbs and universal stdin hook normalizer (`phonebook hook pre-tool` / `post-tool`) + `phonebook integrate` for Antigravity, Claude Code, Codex, and OpenCode.
- Native multi-host Vault-generation pull reconciler (`phonebook reconcile`), standalone `secret-rotate verify`, `secret-rotate capture`, and CLI-managed OS daemon installer (`secret-rotate service install` for `launchd` / `systemd --user` / WSL2).

### Added (Documentation & Governance)
- Rewrote root [`README.md`](README.md), [`tools/phonebook/README.md`](tools/phonebook/README.md), and [`tools/rotator/README.md`](tools/rotator/README.md) to match shipped capabilities and remove internal operator couplings.
- Added [`tools/leakguard/README.md`](tools/leakguard/README.md), [`docs/USER_MANUAL.md`](docs/USER_MANUAL.md), [`docs/MANIFEST_SCHEMA.md`](docs/MANIFEST_SCHEMA.md), [`schemas/secrets-manifest.schema.json`](schemas/secrets-manifest.schema.json), [`examples/`](examples/), [`LICENSE`](LICENSE) (Apache-2.0), [`NOTICE`](NOTICE), [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and [`CHANGELOG.md`](CHANGELOG.md).
- Updated bundled [`phonebook` skill](tools/phonebook/skills/phonebook/SKILL.md) to CLI-first guidance for shell-capable coding TUIs and generalized [`rotator` skill](tools/rotator/skills/rotator/SKILL.md).

---

## [0.1.0] — 2026-10 / 2026-12

### Added
- **Monorepo Extraction:** Consolidated `leakguard` (`0.1.0`), `phonebook` (`0.1.0`), and `secret-rotator` (`0.0.1`) into one canonical layered repository with Linux Alpine CI.
- **`leakguard`:** Canonical `redact()` output scrubber and placeholder-aware `CREDENTIAL_SHAPES` detector with value-free `detect_credential_shape_hits(text)` metadata API (`(label, offset, length)`).
- **`phonebook` CLI & XDG Resolution:** Value-free `find`, `where` (including `--host` consume-in-place recipes), `list`, `coverage`, `doctor`, and `use` (stdin injection with `xtrace` refusal and `PHONEBOOK.md` freshness guard).
- **`phonebook-mcp`:** Thin value-free FastMCP server over stdio and Streamable HTTP (`--http`), hardened with `_ChildFDRedirect` stdout/stderr isolation and `PHONEBOOK_MCP_USE_TIMEOUT` process-group termination.
- **`secret-rotator`:** Locked state-machine rotation engine (`rotate`, `mint`, `abort`, `rotate-due`, `drift-check`, `schema-version`, `manifest`, and `audit` subcommands) with 27 declared provider kinds, 26 consumer drivers, 15 verifier kinds, fail-closed state/evidence redaction, and opt-in TypeSafe blast-radius advisory (`audit blast-radius`).
- **Bundled Agent Skills:** Added `phonebook` and `rotator` `SKILL.md` workflows and repository-wide value-free gate (`test_repo_value_free.py`).
