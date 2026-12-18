---
name: rotator
description: Use when auditing credential rotation readiness, planning or performing an authorized rotation or first mint, or recovering a partial rotation with secret-rotate. Never expose secret values; distinguish plans, distribution, verification, revocation, and audit evidence.
---

# Rotator — supervised credential lifecycle

Use the standalone phonebook project's `secret-rotate` CLI. Phonebook MCP currently provides discovery/consumption, not rotation; do not invent rotation MCP tools. Use the phonebook skill to resolve credential keys and safe consumption patterns first.

## Establish the target

- Confirm the manifest path, canonical entry name, command version/source checkout, and intended consumers. Pass `--manifest PATH` after the subcommand; rotator manifest discovery is cwd-relative, not phonebook's XDG resolution.
- Inspect readiness without rotating:
  ```bash
  secret-rotate schema-version --manifest PATH
  secret-rotate show NAME --manifest PATH
  secret-rotate audit matrix --manifest PATH
  secret-rotate audit blast-radius NAME --manifest PATH
  secret-rotate rotate NAME --dry-run --manifest PATH
  ```
- `list`, `audit overdue`, and `audit stuck` are inspection commands. `audit stuck` only lists non-final states older than seven days; no findings does not prove no in-flight rotation.
- `audit consumers --no-probe` avoids default SSH probes. `audit first-mint --no-probe` avoids vault presence probes. `audit regen-phonebook`, `audit backfill-locations --apply`, and `manifest add-source` write files: "audit" is not a mutation boundary.

## Authorization and execution

Get explicit operator authorization for the named credential, consumers, and mutation before `rotate`, `mint`, `abort`, `rotate-due --auto`, or manifest writes. Dry-run is planning evidence, not successful application authentication.

- Before any mutation, verify the installed rotator includes reviewed error/evidence redaction. Until that change is merged and installed, do not run mutation commands: provider/consumer exception text may be persisted or printed verbatim. Do not rely on this skill's warning as a redaction control.
- Run commands only in a controlled terminal whose transcript/output is not automatically published. If an error occurs, do not paste it into chat, tickets, or logs; capture only an independently reviewed, value-free summary.

- Review consumer order and real verifier coverage; a rotation-log consumer is mandatory even for dry-run. Missing verification can become `noop`, not a live authentication check.
- Distribution stops on failure. Verification should precede old-key revocation. Do not assume the modeled grace period is enforced by an actual wait.
- `rotate-due` is plan-only by default; `--auto` executes overdue entries. Supervised consumer kinds may be excluded even with `--include-manual`; do not bypass those exclusions.
- `mint NAME` is first issuance for the `generate` provider and requires a Vaultwarden consumer. Unknown vault presence fails closed. `--force` deliberately overwrites and needs separate explicit approval.
- Preserve vault-before-device consumer ordering and source-of-truth policy. Respect host access boundaries: never SSH to appliances or hosts where SSH is prohibited by policy; use their declared API consumer route (such as `cf_tunnel_creds_json_portainer`).

## Partial failure and recovery

- Never blindly retry a rotation: determine which consumers changed and whether a replacement already exists.
- `rotate NAME --resume` is provider-specific recovery, not universal continuation from the failed step. Some providers reuse durable minted material; others capture/create again. For manual providers, reuse the already-created replacement rather than minting another.
- `abort NAME` marks state aborted; it does **not** restore consumers or revoke a replacement. Treat rollback/revocation as a separate authorized operation.
- Do not abort or start a second rotation while another invocation may still be running. Confirm the prior process has exited and inspect state using an approved, value-free path before recovery; state alone does not prove that no consumer was changed.
- Treat all credentials as single-valued unless the provider/consumer contract explicitly supports multiline values. Avoid shell command substitution or environment-variable expansion that can normalize whitespace/newlines.
- A successful credential change can be followed by manifest/PHONEBOOK update and an `auto/rotator-*` MR. Do not rotate again just to repair a post-success Git/MR failure.

## Evidence and confidentiality

- Never print provider output, raw vault values, raw shape-detector matches, or unreviewed state/error text. Use value-free summaries and safe redaction boundaries; if those boundaries are unavailable, stop rather than reading state into the transcript. CLI output may still include raw exception text until the evidence-hardening change is merged and installed.
- `list`/`show` expose cadence status, not live credential validity. State is replaced per credential and is not append-only history. There is currently no dedicated `status` or `history` CLI command.
- Rotation Markdown history can contain pre-verification "pending" results. A history entry is not proof of verified completion. Verify consumer authentication, revocation, final state, and resulting Git/MR independently, and report unknowns honestly.
- Detector patterns are heuristics, not proof of authenticity or exhaustive leak coverage. Rotation history and local safety events support audit evidence; neither establishes SOC-2 certification.

Authority: `tools/rotator/README.md`, `secret_rotator/cli.py`, `engine.py`, `state.py`, provider/consumer/verifier implementations. Prefer actual `secret-rotate <command> --help` over stale phase labels in documentation.
