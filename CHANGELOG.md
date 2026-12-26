# Changelog

All notable changes to `leakguard`, `phonebook`, and `secret-rotator` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [0.2.6] — 2026-12-26

### Fixed
- **Doctor SoT Derivation (`_has_derivable_sot`):** Recognize `format=gcp_secret_manager` with `role=source_of_truth` as derivable SoT (independent of `PHONEBOOK_LOCAL_HOST`) so GCP Secret Manager entries are not reported as gaps (`MR !44`).

## [0.2.5] — 2026-12-18

### Security & Public Release Hygiene
- Refuse `phonebook use` piping secrets into stdin-reading interpreters (`python3 -`, `bash -s`, `node -`) unless `--env VAR` is passed.
- Add IPv4 fallback on `403` in `HttpGetVerifier` for IPv4-allowlisted endpoints.
- Move machine-local host aliases, default GitLab URL, and `never_ssh_hosts` out of source defaults into `~/.config/phonebook/config.toml` (`secret_rotator._config`) for clean public PyPI/GitHub release.

## [0.2.4] — 2026-12-18

### Fixed
- **Unattended Runner Safety (`plan_due_for_host`):** Excluded `last_rotated: null` (`status == "never"`) bootstrap/un-wired entries by default (`include_never=False`) so `runner tick` never auto-rotates uninitialized entries without explicit `include_never=True`.
- **Cross-Host Schema Validation (`_has_local_sot`):** Stopped restricting `schema_version >= 2` manifest validation via `PHONEBOOK_LOCAL_HOST`, allowing non-Mac hosts with `PHONEBOOK_LOCAL_HOST` exported to validate shared Vaultwarden `host: mac` SoTs cleanly.
- **Linux Verifier Token Inheritance:** Inherited `consumer.token_ref` onto `verify.token_ref` in `RotationEngine._step_verify` and replaced unhandled `FileNotFoundError` in `verifiers/gitlab.py` when macOS `security` CLI is absent with a clean `RuntimeError`.

---

## [0.2.3] — 2026-12-18

### Added & Fixed
- **Public Release Prep:** Replaced private GitLab URL in `NOTICE` with public GitHub origin (`https://github.com/pandadevops/phonebook`), added tag-triggered PyPI Trusted Publisher workflow (`.github/workflows/release.yml`), and added `docs/operations/PUBLIC_RELEASE_CHECKLIST.md`.
- **Native Runner & Service Cutover (`runner_tick` / `service install`):**
  - `runner_tick` now reads `manifest`, `reconcile_only`, `require_rbw_unlocked`, and `[vault_render_env]` from `runner.toml`, renders ephemeral 0600 tmpfs credentials with cleanup in `finally`, and includes `.rotator/ledger/*.json` + `sops` paths in batch commits.
  - `secret-rotate service install` now accepts `--manifest`, `--calendar-hour`, `--calendar-minute`, and `--activate/--no-activate`, injects `~/.local/bin` into unit `PATH`, installs companion `phonebook-rotator-watchdog.timer` on Linux `systemd --user`, and activates native timers/LaunchAgents cleanly.

---

## [0.2.2] — 2026-12-17

### Fixed
- **Error Surfacing & Test Hygiene:** Replaced silent `except Exception: pass` blocks in `resolve._load_host_aliases`, `cli.rotate_due --batch-mr`, and `runner.{_notify_alert,runner_tick}` with explicit value-free `stderr`/console diagnostics; added `pip wheel` fallback to `test_built_wheel_bundles_license_notice_and_no_secrets` so wheel license assertions never skip when `uv` is absent.
- **Documentation Alignment:** Updated `README.md`, `docs/USER_MANUAL.md`, and `tools/rotator/README.md` to reflect root `--manifest` + XDG `~/.config/phonebook/` fallback, `HostSlug` cross-platform portability, and CLI-first agent integration.

---

## [0.2.1] — 2026-12-17

### Fixed
- **`CloudflareProvider` (`saas-cloudflare`):** Fall back to User API Tokens endpoints (`/user/tokens`) when `provider.cf_account_id` is configured alongside a non-`cfat_` User-owned admin token (`User:User Tokens:Edit`) that receives HTTP 401/403 from `/accounts/:id/tokens`; probe `/user/tokens/verify` in `identity_probe` when `cf_account_id` is unset so superseded user tokens are captured and revoked; wire `rollback_new`.
- **`RotationEngine`:** Stamp value-free generation metadata into `.rotator/ledger/<name>.json` on completed rotations and include `.rotator/ledger/<name>.json` plus `sops` consumer ciphertext files in `auto/rotator-*` credential-doc branch commits for multi-host `phonebook reconcile`.
- **`scripts/install-phonebook.sh`:** Fail closed in the PAN-1090 resolver shim when the resolved `TOOLS` directory lacks `phonebook/cli.py`.

---

## [0.2.0] — 2026-12-17

### Added & Changed
- Unified root `pyproject.toml` (`phonebook-sec`) packaging for single-command `uv tool install` / `pipx` distribution alongside `skills/` root layout for `npx skills add`.
- Decoupled portable manifest schema (`Location.host` `HostSlug`, manifest-configured `host_aliases`, `PHONEBOOK_LOCAL_HOST`) with **Vaultwarden (`rbw`) + SOPS (`age`)** as built-in defaults and entry-point plugin hooks (`phonebook.backends`, `phonebook.interconnects`).
- Structured `--json` output across read/planning CLI verbs and universal stdin hook normalizer (`phonebook hook pre-tool` / `post-tool`) + `phonebook integrate` for Antigravity, Claude Code, Codex, and OpenCode.
- Native multi-host Vault-generation pull reconciler (`phonebook reconcile`), standalone `secret-rotate verify`, `secret-rotate capture`, `secret-rotate plan-due --for-host`, `secret-rotate runner tick`, `secret-rotate watchdog`, and CLI-managed OS daemon installer (`secret-rotate service install` for `launchd` / `systemd --user` / WSL2).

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
