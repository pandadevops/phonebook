# Phonebook + rotator portability and TypeScript exploration

**Date:** 2026-09-30  
**Status:** Exploration; no implementation or live credential operations performed.  
**Branch:** `explore/phonebook-rotator-portable-typescript-20260930`

## Executive summary

The current phonebook and rotator are not one small macOS script that can simply be recompiled. They are two separately packaged Python CLIs with meaningful existing behavior, an extensive rotator provider/consumer/verifier surface, and a manifest schema whose source-of-truth rules explicitly encode a Mac + rbw model. The rotator already has a HashiCorp Vault KV-v2 **consumer** (`vault_kv`), but that does not make Vault its general credential backend or make it portable.

Recommended direction: first make the current implementation installable and usable on Linux without changing the credential model; then extract a runtime-neutral TypeScript core with explicit secret-provider and platform-adapter interfaces. Preserve `phonebook` as a value-free index/resolver and `secret-rotate` as the mutation/orchestration tool. Treat rbw, Vault/Vaultwarden, SOPS/age, cloud KMS and OS keychains as distinct adapters, not one interchangeable “KMS.” Keep secrets out of manifests, argv, logs, stdout by default, and persistent application state.

This is an exploration and migration proposal, not a commitment to rewrite every existing integration in one pass.

## Current state found in this checkout

Canonical code-claim ref for this exploration: `937a6eb587df360fbe0bbf6870e3372d578cfcf3` (the new worktree's starting HEAD, as of 2026-09-30). Existing macOS phonebook/rotator worktrees exist separately; no files from them were read or modified.

- **Phonebook** is a standalone Python package at `tools/phonebook/pyproject.toml`, package version `0.1.0`, Python `>=3.11`, with `pyyaml` and `pydantic`; it exposes `phonebook = phonebook.cli:main`.
- **Rotator** is a separate Python package at `tools/rotator/pyproject.toml`, package version `0.0.1`, Python `>=3.11`, and exposes `secret-rotate = secret_rotator.cli:app`. It has many provider, consumer, verifier, CLI, and test modules. Its README documents the broad integration surface and currently describes later release/extraction phases as pending.
- At the exploration baseline, `scripts/install-phonebook.sh` wrote a custom `~/.local/bin/phonebook` shim using `~/infra-manager`, macOS Python framework/Homebrew paths, and repo/worktree detection. The current portability slice replaces that installer with a per-user virtualenv install; this does not yet provide published package releases or portable secret retrieval.
- The remote-use guide `docs/security/phonebook-remote-patterns.md` explicitly describes the phonebook as Mac-rooted and recommends consuming values in place on remote hosts rather than running phonebook remotely.
- Rotator docs and code contain a mixture of portable and macOS-specific assumptions: Keychain consumer/verifier paths, `host=mac` source-of-truth validation, RBW calls distributed across providers/consumers/verifiers, and host-specific discovery behavior. `tools/rotator/secret_rotator/consumers/vault_kv.py` writes a secret to Vault KV v2 and resolves its Vault token from env or rbw; it is not a generic source-provider abstraction.
- **Important security/design distinction:** Vaultwarden is a Bitwarden-compatible password-manager server, while HashiCorp Vault is a secrets-management system. They are not the same backend. The current code names Vaultwarden access `rbw`/`vw`; `vault_kv` means HashiCorp Vault KV-v2. Avoid conflating them in configuration or product language.
- Existing architectural decision in `docs/sessions/2026-09-20-phonebook-opencode-plugin-decision.md` puts a native OpenCode plugin in front of the existing Python lookup path. A TypeScript core may change the bridge choice, but the plugin should remain a small adapter and never become a second source of truth.

## Goals and boundaries

### Goals

1. Install and run on macOS and Linux (including Raspberry Pi OS on Pi 5), with a documented Unix portability baseline.
2. Permit a host to use an explicitly configured credential source available there, including rbw/Bitwarden-compatible CLI, HashiCorp Vault/OpenBao, SOPS+age, or a cloud workload identity/KMS-backed service.
3. Distribute versioned packages/releases independently of this infrastructure repository while keeping per-project manifests and policy with their consumers.
4. Migrate behavior incrementally and retain parity tests for security invariants and supported workflows.
5. Make platform capabilities explicit: unsupported Keychain behavior must not break unrelated Linux flows.

### Not in scope for the first portable release

- Replacing the existing manifest/schema or rewriting every SaaS API integration.
- Running a network-accessible “secret broker” on the Pi or exposing a vault API to agents by default.
- Treating cloud KMS as a password manager or a direct lookup API. KMS encrypts/decrypts data keys; a secret manager/vault typically stores and versions secret values.
- Automatically migrating Vaultwarden items or rotating production credentials during the code migration.
- Removing the current Mac workflow before a Linux workflow has parity and operator acceptance.

## Proposed architecture

```text
phonebook CLI / OpenCode adapter       secret-rotate CLI
             |                                  |
             +---- shared typed domain/core ---+
                   manifest + policy
                   lookup / rotation plans
                   redaction + audit events
                            |
                 SecretProvider interface
        +-----------+-----------+-------------+--------------+
        |           |           |             |              |
      rbw CLI   Vault/OpenBao  SOPS+age   cloud secret mgr  env (explicit)
        |           |           |             |
        +-----------+-----------+-------------+
                            |
                 Platform/transport adapters
             Unix process/fs/locks; optional Keychain
```

The core should own canonical key resolution, policy, manifest validation, command planning, and value-free audit metadata. Providers should own credential retrieval and writes. Platform adapters should own OS-specific behaviors. No provider should silently fall back to another provider: a named reference must resolve through the configured adapter or fail closed.

Use a TypeScript package workspace (for example, `packages/core`, `packages/cli`, `packages/providers/*`) and publish a CLI artifact. A single package initially is also reasonable if that keeps the migration smaller; module boundaries matter more than premature package count. Keep phonebook and rotator commands as separate entry points over shared modules.

## Secret-provider model

Introduce an explicit, versioned reference grammar rather than encoding backend assumptions in host labels. Illustrative shapes (final grammar requires a schema migration design):

- `rbw://<item>` — invoke the installed `rbw` CLI; no new Bitwarden API client or master-password handling in the app.
- `vault://<mount>/<path>#<field>` — read from HashiCorp Vault KV; use Vault token/workload auth supplied by the runtime, not a token embedded in the manifest.
- `sops://<path>#<key>` — decrypt only when invoked, using the host's configured age/KMS identity.
- `cloud-secret://<provider>/<project>/<name>` — delegate identity and access control to the relevant cloud secret manager; cloud KMS alone is not a secret locator.
- `env://<NAME>` — explicit process environment input; do not print or persist it.

For rotation writes, keep source-of-truth and destination/consumer roles separate. A secret may have one source-of-truth location and multiple consumers, and a destination write must not implicitly become the new source of truth. Model provider operations as `get`, optional `put/version`, and metadata-only `probe`; mutations must require an explicit plan/approval path. Define provider capabilities and error classes (absent, locked/unauthorized, unavailable, malformed reference) so “unknown” never becomes “absent.”

### rbw integration

- Initially shell out to `rbw` using argv arrays (never shell interpolation), bounded timeout, and captured output. Ensure values are not included in exceptions, structured logs, traces, or diagnostics.
- Keep CLI-specific behavior in one rbw adapter. Avoid today’s drift pattern of repeated raw `rbw get` subprocesses across integrations.
- Do not attempt to solve rbw's local cache/unlock model by copying master credentials to remote hosts. Each host needs an intentional authentication and cache policy; interactive unlock and unattended service operation are distinct modes.
- Test with a fake executable and temp home; tests must never require a real vault or contain real values.

### HashiCorp Vault / OpenBao and KMS integration

- Reuse the existing KV-v2 consumer behavior only after extracting a shared HTTP client/provider boundary and validating its patch/readback semantics. Add a **read provider** separately; a consumer that writes rotated values is not enough to support phonebook lookup.
- Prefer workload identity (for example, Kubernetes auth only where Kubernetes is actually available, cloud IAM auth, or a narrowly scoped AppRole) over a long-lived Vault token. For a Pi/server, select an auth method based on its deployment and threat model; do not assume a virtual Kubernetes secure container.
- Bound policies to the required mount/path and operations. Use TLS verification by default; support private CA roots rather than a general `tls_verify=false` escape hatch in production configuration.
- Keep token acquisition outside the manifest. Token/helper output must be treated as secret even when supplied by a command or agent.
- Cloud KMS should wrap/unwrap data-encryption keys for SOPS or a purpose-built encrypted local store. If users need named secret lookup, prefer a secret manager (or Vault/OpenBao) over inventing a KMS-backed database and its rotation/access semantics.
- Do not equate HashiCorp Vault with Vaultwarden. If Vaultwarden remains the operator password vault, rbw is its adapter; HashiCorp Vault/OpenBao is an independent provider with different policy and operational requirements.

## Portability and distribution

### Runtime

- Target supported Node.js LTS versions and Linux arm64/x64 plus macOS arm64/x64. Confirm exact Node baseline before release; publish an explicit support matrix.
- Use Node's cross-platform APIs for paths, process spawning, signals, and file permissions. Avoid `/opt/homebrew`, `/Library/Frameworks`, Keychain assumptions, and shell-specific behavior in core modules.
- Keep native dependencies to a minimum for Pi arm64. If filesystem locking is required, test the chosen implementation on Linux and macOS; do not assume `flock` semantics are portable to every Unix.
- Provide a `npm`/package-manager install for development and a versioned release artifact (npm package and/or self-contained binaries). Pin dependencies, generate an SBOM, sign/checksum release artifacts, and test clean installation without this repo checkout.
- Keep repo-local manifest discovery as a development/operator convenience. Installed commands should accept explicit config/manifest paths and support XDG paths (`$XDG_CONFIG_HOME`, `$XDG_STATE_HOME`) on Unix, with macOS defaults as a fallback.

### State and filesystem

- State remains value-free: operation IDs, step/status, provider object/version IDs, timestamps, and non-secret outcomes only.
- Create state/config files with restrictive permissions; reject unsafe permissions where secrets or tokens are cached. Never write resolved secret values into rotator state.
- Define locking/concurrency behavior and atomic writes on Linux/macOS; document network filesystem limitations. Avoid making a laptop's FileVault the only security control for state on a server.
- Provide systemd service/timer examples for headless audit/rotation tasks only after auth, locking, auditability, and recovery are specified. No launchd-only runtime dependency in the core.

## TypeScript migration strategy

1. **Portability baseline (no language rewrite):** isolate OS-specific lookup/installer behavior, add Linux CI and fake-provider tests for current Python packages, define explicit config and XDG paths. This validates the desired user workflows before introducing migration churn.
2. **Contract extraction:** document current CLI commands, exit codes, manifest rules, source-of-truth invariants, supported provider/consumer/verifier behavior, and security tests. Add JSON fixtures and value-free golden output tests.
3. **TypeScript core + vertical slice:** implement schema parsing/validation, `phonebook find/list/show`, and one provider read path behind interfaces. Prefer rbw CLI as the first adapter if preserving Vaultwarden is the priority; alternatively Vault KV read if server-side access is the primary desired Pi workflow. Keep the Python implementation operational.
4. **Parity bridge:** compare old/new read-only results and diagnostics against fixture manifests. Add `phonebook use` with a carefully constrained child-process/stdin contract and leak tests; do not emulate Python behavior by spawning Python for every operation indefinitely.
5. **Rotator vertical slice:** port dry-run planning, state transitions, locking, and one low-risk consumer/provider pair. Mutation support remains gated; require explicit operator confirmation and verification-before-revoke.
6. **Incremental integration migration:** port adapters by risk/value, use compatibility fixtures, and retain Python tests until equivalent parity coverage passes. Avoid a big-bang rewrite of the many SaaS surfaces.
7. **Distribution pilot:** install on a disposable Linux host or Pi 5 under a dedicated unprivileged account; test local, noninteractive, reboot, upgrade, rollback, and credential-unavailable behavior before production rotation.
8. **Cutover and retirement:** only after operator-approved parity, release rollback plan, and host-by-host migration. Retire Python components separately; keep manifest compatibility until all consumers have moved.

## Security requirements / acceptance criteria

- Secrets do not appear in argv, logs, error strings, telemetry, manifests, state files, test snapshots, or default stdout. Explicit user-directed secret output is outside default phonebook flows and must be separately guarded.
- No secret is sent to a model, analytics service, crash reporter, or remote build system.
- Missing, locked, unauthorized, or unavailable provider is distinguishable from confirmed absence; uncertain lookup fails closed.
- Provider selection is explicit and auditable; no silent backend fallback or cross-host credential copying.
- Child process execution uses argument arrays, fixed executable allowlists/configuration, bounded timeouts, and controlled environment inheritance.
- TLS verification is on by default; least-privilege provider roles and narrow secret paths are documented and tested.
- Rotation remains a state machine with a lock, resumable value-free state, distribution verification, grace period, and only then revocation.
- Cross-platform CI includes Linux arm64 or a representative emulated/build check plus a Pi 5 pilot before claiming Pi support.
- A clean-host package install can run `phonebook --help`, value-free lookup, and dry-run without the source repo or macOS tools.

## Decisions still open

1. Is the initial Linux use case **lookup-only on the Pi**, or full rotation/mutation there? Recommendation: start lookup-only, then allow rotations only for secrets whose auth, consumer ordering, and recovery are explicitly designed for unattended hosts.
2. Is the desired canonical source still Vaultwarden via rbw, HashiCorp Vault/OpenBao, SOPS/age, or a per-secret mix? Recommendation: support per-secret explicit references while preserving a single declared source of truth per entry.
3. Is the primary distribution npm, self-contained binaries, or both? Recommendation: npm package first for maintainability, add binaries only if a clean Pi install demonstrates Node/package-manager friction.
4. Does the OpenCode adapter need to be TypeScript-native and use the shared TS provider directly, or can it call the installed phonebook CLI? Recommendation: native plugin calls a stable CLI/library boundary and remains thin; do not duplicate provider policy in plugin code.
5. What minimum Node version and Linux distributions are actually required on Pi 5 and servers?

## Evidence reviewed

- `tools/phonebook/pyproject.toml` — phonebook packaging and dependencies.
- `tools/rotator/pyproject.toml` — rotator packaging and dependencies.
- `scripts/install-phonebook.sh` — current canonical-path and macOS Python shim behavior.
- `docs/security/phonebook-remote-patterns.md` — current Mac-rooted/remote-consume design.
- `tools/rotator/README.md` — current operator install, provider/consumer coverage, and phase notes.
- `tools/rotator/secret_rotator/paths.py` — worktree-aware manifest discovery.
- `tools/rotator/secret_rotator/consumers/vault_kv.py` — existing Vault KV-v2 write consumer and rbw/env token lookup.
- `tools/rotator/secret_rotator/consumers/__init__.py` — consumer registry and lazy-loading pattern.
- `docs/sessions/2026-09-20-phonebook-opencode-plugin-decision.md` — OpenCode integration intent and security invariants.

No secrets, live services, vaults, or remote hosts were accessed. External product-documentation research was not completed in this pass; provider auth/API specifics must be verified against current vendor documentation before implementation.
