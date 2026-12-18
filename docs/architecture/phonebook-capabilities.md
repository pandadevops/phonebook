# Phonebook capability map and delivery gaps

**Scope:** standalone `phonebook` repository and its integration boundary with
consuming infrastructure repositories (such as an `infra-manager` deployment repo). This is a source-code capability review, not a statement that every component is
deployed, enabled, or operational. “SOC 2 support” below means evidence-supporting controls only;
it is not an audit opinion or certification.

## Current architecture

```text
Phonebook CLI + manifest ── thin MCP adapter ── agent skill
          │
          ├── rbw / SOPS source readers and controlled stdin injection
          ├── leakguard shape matching + output redaction
          └── secret-rotate provider → ordered consumers → verifier
                    │                         └── local state + Markdown rotation log
                    └── infra-manager bot/bridge integration (deployment not inferred)
```

### Capability inventory

| Piece | Exists today (source evidence) | Gap / boundary |
|---|---|---|
| **1. Rotator** | `tools/rotator/secret_rotator/cli.py` exposes list/show, `rotate`, `mint`, `rotate --resume`, `abort`, rotate-due, drift-check and audit commands. Provider, consumer, verifier, state, and Git-flow modules implement the lifecycle. `tools/rotator/README.md` documents installation and operator workflows. | The engine is Python; do not present a TypeScript port as delivered. State is per-secret resumable state, not append-only event history. There is no dedicated `status` or `history` command. `abort` marks state; it is not rollback. Resume is provider-specific. Audit output is not proof of deployment or live authentication. Exception redaction and final verification-history semantics require hardening before broader agent mutation exposure. |
| **2. Shape-secret detector** | `tools/leakguard/credential_shapes.py` has the canonical credential-shape registry, raw `find_credential_shapes(text)` returning `(label, matched_text)` pairs, and value-free `detect_credential_shape_hits(text)` returning `(label, offset, length)`. `tools/rotator/secret_rotator/credential_shapes.py` re-exports both; tests pin matching parity and value-free output. | The raw finder remains for compatibility and test-only parity; the 2026-10-12 audit found no production reporting/serialization call sites in the inspected standalone phonebook worktree or the inspected (dirty, `auto/rotator-*` branch) `infra-manager` worktree. This is a checkout-only observation, not a fleet-wide/all-branches audit. New reporting code must use the metadata API. Re-run the caller audit when adding integrations; never expose raw hits through MCP, logs, ledger, or alerts. `detect_hits` in `redact.py` uses a different rule set and remains non-equivalent. Detection is heuristic, not exhaustive and not proof of authenticity. |
| **3. Vault, storage, management, injection** | Phonebook readers and CLI (`tools/phonebook/readers.py`, `cli.py`) support configured rbw/SOPS sources and controlled `use` injection. MCP tools in `tools/phonebook/mcp_server.py` expose metadata and `use` without a secret-value-returning tool. Rotator includes Vaultwarden (`rbw`) and SOPS consumers plus a separate HashiCorp Vault KV consumer (`tools/rotator/secret_rotator/consumers/`). | Treat rbw/Vaultwarden, SOPS/age, and HashiCorp Vault as distinct backends with different read/write and authority semantics. Vault KV consumer is a rotation destination, not a generic secret reader. Linux metadata/install support does not imply portable secret retrieval/injection (`README.md`, Linux portability section). Stdin injection and metadata-only MCP return objects do not guarantee that an arbitrary invoked process cannot echo a credential: the CLI `use` path inherits the shell's stdout/stderr, and the MCP `phonebook_use` path discards child stdout/stderr via an fd-level redirect (breadcrumb-only contract; see `tests/test_stdio_corruption.py`). Define lifecycle permissions, source-of-truth selection, versioning, backup/recovery, access audit, and deletion before adding generalized storage MCP tools. No tool may return raw secret values. |
| **4. SOC-2-oriented leak ledger, history, tracker, alerts** | `audit matrix` targets consumer coverage review (CC6.1). Rotator has resumable state and a Markdown rotation-log consumer. `leakguard` detects/redacts value shapes. Adjacent `infra-manager` contains rotation-event documentation and Telegram bot/bridge integration source (`bot_manager/plugins/rotator.py`, `tools/rotator-bridge/`). | Rotation history is not yet a trustworthy, append-only leak-incident ledger. Rotator log can record verification as pending before verification, and operational notes distinguish external verification. Bot plugin/bridge source does not prove enabled deployment; inspect configuration and live health separately. Define incident schema, privacy-minimized fields, append-only/tamper evidence, actor/source, timestamps, disposition, retention, access control, alert delivery/failure history, and response ownership before claiming control evidence. SOC 2 compliance cannot be inferred from these artifacts. |

## Recommended delivery sequence

1. **Secure evidence boundaries:** ensure provider/consumer/verifier exception text and persisted rotation evidence are redacted or fail closed. Define when the rotation record becomes verified, and retain both outcome and evidence without recording values.
2. **Rotator skill:** publish the current CLI workflow only after source verification; call out mutation authorization, provider-specific resume, abort-not-rollback, and verification limits. Do not invent rotation MCP tools.
3. **Value-free detector integrations:** the metadata-only API is already merged. The 2026-10-12 caller audit found no production consumers of the raw finder in this repo or the checked `infra-manager` tree. Keep raw matches internal/compatible; any new reporting integration must use label/offset/length metadata and include parity/value-free tests.
4. **Read-only agent surfaces:** expose carefully bounded rotation readiness/status and detector diagnostics through MCP only once they can guarantee value-free output. Existing `phonebook_use` remains the sole injection primitive; don't add a value-read tool.
5. **Vault lifecycle model:** document and test each backend independently—rbw, SOPS, HashiCorp Vault—covering source-of-truth, read/write, injection, rotation, recovery, and audit permissions. Only then consider broader management tools.
6. **Dedicated leak-event ledger:** separate from rotation history and generic safety logs. Begin with local append-only events containing no matched values; define schema, tamper evidence, retention, access, and query rules. Test failure paths and redaction at the persistence boundary.
7. **Alerts and enforcement:** after ledger contracts are proven, add Telegram/plugin alerts with minimal redacted payloads and delivery receipts; keep disabled by default until explicitly configured. Add opt-in hooks/pre-commit only after false-positive, bypass, and recovery behavior is tested. Verify live enablement independently.
8. **Compliance mapping:** map implemented evidence and control owners to SOC 2 criteria with retention/access/incident-response proof. Describe as “supports evidence collection,” never “SOC 2 compliant” without an independent audit.

## Documentation cautions

Older documents are historical context, not capability inventories. `tools/rotator/README.md`
retains infra-manager-specific guidance and legacy phase summaries; its statement that state
files contain no secret values is not an enforced persistence guarantee before evidence hardening.
`docs/architecture/migration-plan.md` lists `tools/leakguard/blast_radius.py`, which is absent from
this checkout. Verify current capabilities against implementation source.

## Status at review

- Phonebook MCP and the `phonebook` skill are merged in the standalone project (MRs !15 and !16).
- The user-level roster guard invokes `~/.config/opencode/scripts/validate-native-roster.py` to validate native/compat skill and agent freshness; it does not install or distribute the standalone phonebook skill.
- Rotator evidence hardening (MR !17), metadata-only detector API (MR !18), capability roadmap (MR !19), and rotator skill (MR !20) are merged in the standalone project; the skill is installed in the operator's OpenCode/Claude/universal user roots, but that install is not a general distribution mechanism.
- The detector caller audit covered the current standalone phonebook worktree and one dirty, non-main `infra-manager` worktree only; it is not evidence about other branches, repositories, or deployed artifacts. The dedicated leak-event ledger/alert path is not established as shipped by this review.
- `infra-manager` integrations must be checked in their own repository and against live configuration; source presence alone is not operational verification.
