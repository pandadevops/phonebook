# secret-rotator (`tools/rotator`)

Manifest-driven, fail-closed credential minting, rotation, distribution, verification, and audit CLI (`secret-rotate`).

Built on `pydantic>=2.5`, `typer`, `httpx`, and sibling packages `leakguard` and `phonebook`.

---

## Overview & Lifecycle State Machine

`secret-rotate` drives credentials declared in a `secrets-manifest.yaml` through a locked, resumable per-secret state machine without writing secret material to stdout, state files, or git history:

```text
pending ──► created ──► distributed ──► verified ──► revoked ──► done
               │             │              │            │
               └─────────────┴──────────────┴────────────┴──► on failure: stuck
                                                              on operator abort: aborted
```

- **Per-secret lock:** `<manifest-dir>/tools/rotator/.state/<name>.lock` (non-blocking `flock`; prevents concurrent rotation of the same credential).
- **Per-secret state:** `<manifest-dir>/tools/rotator/.state/<name>.json` (gitignored, value-redacted via `leakguard` + `scrub_text`; tracks current step and key IDs, not append-only history).
- **Ordered distribution:** Vault/durable source-of-truth consumers (`vw_entry`, `sops`) run **before** downstream device/SaaS consumers so partial failures never cause unrecoverable single-value lockouts.
- **Verification before revocation:** Old provider keys are revoked only after every consumer write and configured verifier pass.

---

## Installation & Manifest Discovery

Install all three monorepo packages from the repository root:

```bash
bash scripts/install-phonebook.sh
```

> **Note:** `secret-rotator` depends on `leakguard` and `phonebook`, which are sibling packages in this repository rather than PyPI releases. Re-run `bash scripts/install-phonebook.sh` (or `pip install -e` in order `leakguard` → `phonebook` → `rotator`) after pulling source updates.

### Manifest Discovery

`find_manifest_path()` resolves `--manifest PATH` (accepted both on the root `secret-rotate` command and on subcommands), then `PHONEBOOK_MANIFEST`, then walks upward from `cwd` for `secrets-manifest.yaml`, and finally falls back to `${XDG_CONFIG_HOME:-~/.config}/phonebook/secrets-manifest.yaml`:

```bash
secret-rotate schema-version --manifest /path/to/secrets-manifest.yaml
secret-rotate list --manifest /path/to/secrets-manifest.yaml
```

---

## CLI Command Reference

### Read-Only Inspection & Drift Detection

```bash
secret-rotate schema-version [--manifest PATH]          # Validate manifest schema (v1/v2) & SoT invariants
secret-rotate list [--status overdue|warn|current|never] [--manifest PATH]
secret-rotate show <name> [--manifest PATH]             # Full value-free metadata view of one entry
secret-rotate drift-check [<name>] [--manifest PATH]    # Compare GitLab CI var hash vs rbw SoT (read-only)

secret-rotate audit overdue [--manifest PATH]           # Overdue + warn (<=14d) + never-rotated entries
secret-rotate audit matrix [--manifest PATH]            # Secret x consumer access matrix (SOC 2 CC6.1 aid)
secret-rotate audit stuck [--manifest PATH]             # Non-final state files older than 7 days
secret-rotate audit consumers [<name>] [--no-probe]     # Pre-rotation consumer readiness (--no-probe skips SSH)
secret-rotate audit first-mint [--no-probe]             # Entries awaiting initial mint (--no-probe skips rbw)
secret-rotate audit blast-radius <name> [--typesafe]    # Deterministic + opt-in TypeSafe blast-radius review
```

### Index & Manifest Maintenance (Writes Files — Not Read-Only)

```bash
secret-rotate audit regen-phonebook [--manifest PATH]   # Render value-free docs/security/PHONEBOOK.md
secret-rotate audit backfill-locations [--apply]        # Derive locations[] mechanically from consumers[]
secret-rotate manifest add-source ...                   # Administrator-approved value-free manifest edits
```

### Supervised Mutation Commands (Require Explicit Operator Authorization)

```bash
# Preview rotation plan without minting or mutating consumers
secret-rotate rotate <name> --dry-run [--manifest PATH]

# Execute full rotation lifecycle
secret-rotate rotate <name> [--manifest PATH]

# Resume an interrupted rotation (provider-specific semantics — see Recovery below)
secret-rotate rotate <name> --resume [--manifest PATH]

# Mark an in-flight state file aborted (does NOT roll back consumers or revoke keys)
secret-rotate abort <name> [--manifest PATH]

# First-time issuance for provider.kind=generate (fails closed if vault presence is unknown)
secret-rotate mint <name> [--dry-run] [--force] [--manifest PATH]

# Batch cadence runner: plan-only by default; --auto executes eligible overdue entries
secret-rotate rotate-due [--auto] [--include-manual] [--manifest PATH]
```

---

## Shipped Provider, Consumer, and Verifier Catalog

### Providers (`secret_rotator/providers/`)

| Kind | Execution Mode | Notes |
|---|---|---|
| `generate` | Automated (`rotate` & `mint`) | Canonical CSPRNG generation via `rbw generate` (`random`, `alphanum`, `numeric`, `passphrase`, `nonconfusables`) |
| `local` | Automated (`rotate`) | Legacy local random generator retained for existing entries |
| `saas-cloudflare` | Automated (`rotate`, `rotate-due`) | Cloudflare API token create/revoke lifecycle |
| `saas-cf-tunnel` | Automated (`rotate`, `rotate-due`) | Cloudflare Tunnel connector credential rotation |
| `saas-google-api-key` | Automated (`rotate`, `rotate-due`) | Google Cloud API Keys API create/delete via ADC (`apikeys.googleapis.com`) |
| `saas-gitlab` | Automated (`rotate`, `rotate-due`) | GitLab Personal Access Token create/revoke |
| `saas-gitlab-runner` | Automated (`rotate`, `rotate-due`) | GitLab Runner authentication token rotation |
| `saas-anthropic-admin` | Automated (`rotate`, `rotate-due`) | Anthropic Admin API key lifecycle |
| `saas-anthropic-managed` | Hybrid (`rotate`, `rotate-due`) | Prestaged vault capture + automated distribution & Admin API disable of old key |
| `saas-render-admin` | Automated (`rotate`, `rotate-due`) | Render owner-scoped PAT lifecycle |
| `saas-resend` | Automated (`rotate`, `rotate-due`) | Resend API key create/delete |
| `saas-oci` | Supervised two-token (`rotate`, `rotate-due`) | OCI Container Registry auth token (preflight requires 1 token; validates via `crane`) |
| `saas-portainer` | Automated (`rotate`, `rotate-due`) | Portainer personal access token create/delete |
| `ssh-postgres` | Automated (`rotate`) | Remote PostgreSQL `ALTER ROLE` password rotation over SSH |
| `manual`, `saas-telegram`, `saas-openai`, `saas-linear`, `saas-google-oauth`, `saas-n8n`, `saas-sentry`, `saas-anthropic` | Operator-supervised (`MANUAL_PROVIDER_KINDS`) | Guided human/vault capture + automated downstream consumer distribution & verification |
| `saas`, `saas-render` | Metadata / consumer-only | Inventory tracking only; not provider-rotatable |
| `saas-aws`, `saas-gcp`, `saas-github`, `saas-bitbucket` | Schema-reserved | Accepted in `schema.py`; not yet wired in `cli.py` `supported_kinds` |

### Consumers (`secret_rotator/consumers/`)

| Kind | Target Surface | Delivery / Safety Notes |
|---|---|---|
| `vw_entry` | Vaultwarden / Bitwarden (`rbw`) | Durable source-of-truth write; **must precede** single-value live push consumers |
| `sops` | SOPS + `age` encrypted YAML | Updates `sops_field` in `sops_path` (`SOPS_AGE_KEY_FILE` required) |
| `vault_kv` | HashiCorp Vault KV-v2 | HTTP API field write (rotation destination, not a `phonebook use` reader) |
| `keychain` | macOS Keychain | `security` internet/generic password update |
| `file` | Local file / `.env` | `KEY=VALUE` replacement or mode-`0600` whole-file write |
| `ssh_env` | Remote `.env` file over SSH | Stdin-piped update + optional `value_template` (`{value}`) & service restart |
| `ssh_json_field` | Remote JSON file over SSH | Updates one top-level JSON field via SSH stdin |
| `ssh_docker_login` | Remote Docker `config.json` | SSH stdin `docker login --password-stdin`, staged pull test, atomic `0600` install (operator-gated in `rotate-due`) |
| `git_credentials` | Remote `~/.git-credentials` | Matches `(scheme, user, host_domain)` over SSH stdin |
| `sqlite_field` | Remote SQLite DB column/JSON | Parameterized `json_set` update over SSH |
| `gitlab-ci-var` | GitLab project CI/CD variable | `PUT /api/v4/projects/:id/variables/:key` (supports environment scopes) |
| `gitlab_runner_config` | Remote GitLab `config.toml` | Updates `[[runners]]` token by runner `name` or `id` |
| `gitlab_webhook` | GitLab project webhook | `PUT /api/v4/projects/:path/hooks/:id` secret token |
| `glab_auth` | Local `glab` CLI auth store | `glab auth login --stdin` |
| `render-env` / `render` | Render service environment | Render REST API env-var update |
| `cf_worker_secret` | Cloudflare Worker secret binding | Cloudflare API binding update (must follow `vw_entry`) |
| `cf_tunnel_creds_json` | Remote `cloudflared` JSON | Decodes tunnel token to `creds.json` over SSH |
| `cf_tunnel_creds_json_portainer` | Portainer-managed container | Writes `creds.json` + restarts container via Portainer API (for no-SSH hosts) |
| `omada_password` | TP-Link Omada SDN controller | API user password update (**schema-enforced after `vw_entry`**; excluded from `rotate-due --auto`) |
| `nut_cred` | Network UPS Tools (`upsd`/`upsmon`) | Coordinated credential update across NUT config files |
| `docker_mailserver_account` / `docker_mailserver_relay` | Docker Mailserver | Updates mailbox password or Postfix SASL relay credentials over SSH stdin |
| `rotation_log` | Markdown audit log | Appends value-free record to `rotation-events.md` |
| `manual` | Human-applied surface | Prompts/records supervised manual consumer step (`n8n_credential` is retired for API writes; use `Location.format` only) |

### Verifiers (`secret_rotator/verifiers/`)

| Kind | Verification Check |
|---|---|
| `http_get` | HTTP request with templated header/body (`{{ secret_value }}`), automatic retry across service restarts (6 attempts / 10s) |
| `http_200` | Unauthenticated HTTP health probe expecting `200` (or `expect_status`) |
| `cf-token-verify` | Cloudflare token verification endpoint (user or `cf_account_id`-scoped) |
| `gitlab-pat-verify` | `GET /api/v4/personal_access_tokens/self` (`active=true` + optional `expected_user` identity check) |
| `gitlab-runner-verify` | `POST /api/v4/runners/verify` against live runner token |
| `gitlab-var-present` | Confirms masked GitLab CI variable exists and `updated_at` reflects rotation |
| `gitlab-var-drift` | Compares SHA-256 of live GitLab variable against `rbw` SoT (with `value_template` rendering) |
| `render-env-present` | Confirms Render service env-var presence |
| `tg_get_me` | Telegram `getMe` probe with `expect_bot_id` identity binding |
| `omada_login` | Authenticates as `omada_target_user` with the rotated password (`errorCode == 0`) |
| `noop` | Explicit no-op marker when consumer write itself performs live verification (do not mistake for live app auth) |

---

## Recovery, Safety Rules, and TypeSafe Blast-Radius Advisory

### Recovery Semantics
- **Never blindly retry a failed rotation.** Check which consumers already received the new secret first.
- **`--resume` is provider-specific:** providers such as `saas-oci` read the already-minted token back from the first durable `vw_entry` consumer so a second replacement token is not created; other providers may capture or mint anew.
- **`abort <name>` is state bookkeeping only:** it marks `.state/<name>.json` as `aborted`. It does **not** roll back already-written consumers or revoke newly minted provider credentials.
- **`audit stuck` threshold:** only flags non-final `.state/*.json` files older than **7 days**; inspect `.state/` metadata (without printing raw error strings) to check recent in-flight runs.

### Opt-In TypeSafe Blast-Radius Review
`secret-rotate audit blast-radius <name>` evaluates deterministic blockers (`missing_provider`, `no_consumers`, `manual_consumer`, `missing_verifier`, `incomplete_or_untrusted_inventory`) locally with zero network traffic. Passing `--typesafe` with `TYPESAFE_ROTATOR_BLAST_RADIUS=live` and `TYPESAFE_API_KEY` sends **only** value-free kind/count metadata (no secret names, hosts, URLs, paths, or values) to `https://api.typesafe.ai/v1/systemone` and fails closed below `0.80` confidence. Outcomes are strictly advisory.

---

## Operator Appendix: Vaultwarden (`rbw`) Interactive Capture

When capturing net-new SaaS-issued credentials (`ManualProvider`) on macOS or over SSH:

```bash
# Local macOS GUI session:
pin '<entry-name>' '<short-description>' | EDITOR='cp /dev/stdin' rbw add '<entry-name>'

# Headless / SSH / agent terminal (forces curses pinentry so GUI pinentry-mac cannot hang):
pin -t '<entry-name>' '<short-description>' | EDITOR='cp /dev/stdin' rbw add '<entry-name>'
```

Operational safeguards:
1. Always pass `<entry-name>` as the first `pin` argument so dialogs remain identifiable.
2. Check `rbw unlocked` before unlocking; never place an unconditional `rbw unlock` inside a pipeline.
3. After any interrupted capture, check `rbw list --fields id,name | awk '$2=="<entry-name>"'` to ensure no empty duplicate items were created before running `rbw sync`.
4. To update an existing item via stdin, verify post-write length/hash or remove-and-add by UUID (`EDITOR='cp /dev/stdin' rbw edit` can silently no-op on some `rbw` versions).

---

## Tests

```bash
pytest tools/rotator/tests -v
```
