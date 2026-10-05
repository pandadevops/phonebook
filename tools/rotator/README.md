# secret-rotator

Manifest-driven secret rotator. Phase 4 = SaaS (Cloudflare) provider + GitLab CI / Render env consumers + matching verifiers.

**Install:** from the repo root — `bash scripts/install-phonebook.sh`
(installs `leakguard`, `phonebook`, and `rotator` in dependency order).

**Manifest:** this package does not own one. `find_manifest_path()` walks up
from cwd to a `secrets-manifest.yaml`, so the rotator runs against whatever
checkout you invoke it in. The live manifest is `secrets-manifest.yaml` in
`pandadevops/infra-manager`.

**Design docs, phase plans, capture instructions, and lessons learned** live in
`pandadevops/infra-manager` under `docs/`. Paths in this file that look like
`../../docs/...` are relative to that repo, not to this one.

> This README was carried over during the module move and still carries
> infra-manager-specific guidance — the manual capture chain below, the
> `~/.zshrc` note, and the worktree drift gotcha are all written for the Mac
> operator checkout. Treat those sections as out of scope here and authoritative
> only in infra-manager.

## Manual capture chain — canonical form (READ BEFORE ANY OPERATOR CAPTURE)

`docs/security/secret-capture.md` is write-protected; this section carries the
authoritative current instructions.

```bash
pin '<entry-name>' '<short-description>' | EDITOR='cp /dev/stdin' rbw add '<entry-name>'
# Over SSH / Termius / agent shells (GUI pinentry-mac dialog CANNOT render —
# it hangs with no window):
pin -t '<entry-name>' '<short-description>' | EDITOR='cp /dev/stdin' rbw add '<entry-name>'
```

Rules that prevent 3-retry waste cycles (learned 2026-09-20 on
`cf-pages-pandasites` — see `docs/lessons-learned.md`):

1. **First `pin` arg is the dialog label and MUST name the target item.** Bare
   `pin "Token" |` is indistinguishable across dialogs and produces orphan items.
2. **GUI backend over SSH = silent hang.** If no dialog appears, do NOT rerun
   blindly or "fix" the consumer. Use `pin -t` (curses in-terminal backend).
3. **Failed attempts can still mint EMPTY vault items.** After any capture —
   successful or not — verify the name exists exactly once:
   `rbw list --fields id,name | awk '$2=="<name>"'`
   If extra entries exist, check emptiness per-UUID with
   `rbw get <uuid> | wc -c` (length only, never the value) and delete the
   empties **by UUID** after operator authorization, then `rbw sync`.
4. **`rbw unlock` must only run when locked** (`rbw unlocked` first); an
   unconditional `rbw unlock` inside a pipe hangs or hijacks the pipe.
   `~/.local/bin/vw-add` was fixed for this 2026-09-20; prefer the direct
   `rbw add` chain above for interactive captures.
5. Know the two failure signatures:
   `ERR 83918950 Inappropriate ioctl for device` → curses backend got the
   GUI-only `OPTION grab`, or lacks `ttyname`/`ttytype` (fixed in `pin -t`).
   No dialog, command hangs → GUI pinentry in a non-Aqua (SSH/agent) context.

## Environment

## Install (local editable)

```bash
# From the repo root. Installs all three modules in dependency order.
bash scripts/install-phonebook.sh
```

Installing this module alone will fail: it declares hard dependencies on
`leakguard` and `phonebook`, which are siblings in this repo and not on PyPI.

> **Editable-install drift gotcha:** `pip install -e` links the installed
> `secret-rotate` binary to whichever **worktree directory** ran the
> install. Working across multiple worktrees → the binary picks up the
> source of *one* worktree only. If you switch worktrees and edit
> `secret_rotator/`, the binary will still execute the linked worktree's
> source until you re-run `pip install -e` from the new worktree.
>
> Symptom: `secret-rotate list` raises `pydantic literal_error` on schema
> values that ARE in the current-worktree source but NOT in the
> previously-linked worktree.
>
> Fix: `cd <current-worktree>/tools/rotator && pip install -e .` once per
> worktree switch, OR set `PYTHONPATH=tools/rotator` and run
> `python3 -m secret_rotator.cli ...` to bypass the editable link.

## Environment

`SOPS_AGE_KEY_FILE` must be set so the `sops` consumer can decrypt+re-encrypt.
Already exported in `~/.zshrc`. Verify with `echo $SOPS_AGE_KEY_FILE`.

Phase 4 SaaS providers + non-sops consumers need credentials in env (or VW
for CF admin key):

| Var | Purpose | Source |
|-----|---------|--------|
| `CLOUDFLARE_ADMIN_KEY` (or `vw://cf-admin-token`) | CF admin token used to issue/revoke rotated tokens. Scope: `User:User Tokens:Edit`. | one-time pin → vw-add |
| `GITLAB_TOKEN` (or Mac Keychain `gitlab.pandaops.dev`) | GitLab project-scope PAT for `gitlab-ci-var` consumer + verifier. | rbw / Keychain |
| `GITLAB_BASE_URL` (optional) | Override default `https://gitlab.pandaops.dev`. | env only |
| `RENDER_API_KEY` | Render API key for `render-env` consumer + verifier. | one-time pin → ~/.config/rotator/.env |
| `RENDER_BASE_URL` (optional) | Override default `https://api.render.com`. | env only |

Mac Keychain ACL must allow `/usr/bin/security` to read the
`gitlab.pandaops.dev` item without re-prompting. One-time fix:

```bash
security set-internet-password-partition-list \
  -s gitlab.pandaops.dev -a oauth2 \
  -S "apple-tool:,apple:,unsigned:" \
  -k ~/Library/Keychains/login.keychain-db
```

## Usage

```bash
# Read-only (Phase 2)
secret-rotate list                          # all secrets + status
secret-rotate list --status overdue         # filter
secret-rotate show <name>                   # one secret detail
secret-rotate audit overdue                 # overdue + warn + never-rotated
secret-rotate audit matrix                  # secret × consumer matrix (SOC-2 CC6.1)
secret-rotate audit stuck                   # stuck rotation state files (>7d non-final)
secret-rotate schema-version                # manifest + rotator versions

# Mutating (Phase 3)
secret-rotate rotate <name>                 # full state-machine rotation
secret-rotate rotate <name> --dry-run       # preview only, no consumer writes
secret-rotate rotate <name> --resume        # restart in-flight rotation from pending
secret-rotate abort <name>                  # mark in-flight state as aborted

# Mint net-new secrets (PAN-896) — provider.kind=generate
secret-rotate mint <name>                   # idempotency-guarded first generation
secret-rotate mint <name> --dry-run         # preview plan only
secret-rotate mint <name> --force           # deliberate re-mint (OVERWRITES vault item)
```

## OCI auth-token rotation (`saas-oci`)

`saas-oci` is a supervised two-token rotation for OCI Container Registry.
Oracle permits at most two auth tokens per user, so the provider fails closed
unless preflight finds exactly one. It mints one replacement with the OCI CLI,
validates it against the configured OCIR image using `crane`, distributes it,
and deletes the old token only after all consumers and verifiers pass.

The OCI CLI profile provides signed OCI API access. `admin_key_ref` points at
the Vaultwarden item holding the current registry token, while that item's
username field supplies the OCIR login name. On a partial distribution failure,
`--resume` reads the already-minted value back from the first durable
Vaultwarden consumer; it never creates a second replacement token. If no real
consumer succeeded, the engine revokes the undelivered mint before retrying.

The paired `ssh_docker_login` consumer sends the token only through SSH stdin to
`docker login --password-stdin`. It stages a private temporary Docker config,
performs an authenticated pull, atomically installs mode-0600 `config.json`, and
pulls once more through the installed config. Do not replace its static remote
reader with an SSH heredoc: a heredoc would consume stdin before Docker can read
the token.

Prerequisites: an authenticated OCI CLI profile, `crane`, `rbw`, SSH access to
each Docker host, and exactly one active OCI auth token before starting. OCI
auth-token and OCIR login behavior are documented by Oracle:

- https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/iam/auth-token/create.html
- https://docs.oracle.com/en-us/iaas/Content/Registry/Tasks/registrypullingimagesusingthedockercli.htm

## Minting net-new secrets (`generate` provider, PAN-896)

`rotate` rotates *existing* secrets. `mint` *generates* a net-new one and distributes it
through the normal consumer chain. The `generate` provider delegates generation to
`rbw generate` (one CSPRNG, no hand-rolled charset zoo) — `rbw` is the generator, the
value flows stdout → engine → consumers like any other provider.

Declare a `generate`-kind secret in the manifest:

```yaml
- name: my-new-key
  provider:
    kind: generate
    key_name: my-new-key
    generate_recipe: alphanum   # random | alphanum | numeric | passphrase | nonconfusables
    length: 32                  # char count (WORD count when recipe=passphrase)
  consumers:
  - kind: vw_entry              # REQUIRED — mint must land in a vault item
    vw_item_name: my-new-key
```

| Recipe | `rbw generate` flag | Output |
|--------|---------------------|--------|
| `random` | (none) | full charset incl. symbols |
| `alphanum` | `--no-symbols` | letters + digits |
| `numeric` | `--only-numbers` | digits (PINs) |
| `passphrase` | `--diceware` | N EFF-wordlist words (`length` = word count) |
| `nonconfusables` | `--nonconfusables` | no visually-similar chars |

**Idempotency — fails closed.** `mint` probes the vault item by name (`rbw list`, never
`rbw get`). `present` → no-op; affirmative `absent` → proceeds; **`unknown` (rbw missing /
`rbw list` failed) → aborts (exit 5)** rather than risk overwriting a live secret. Re-mint
deliberately with `--force`.

**Not a mint case:** SaaS-issued, format-locked secrets (`sk-…`, `glpat-…`, `ptr_…`, any
`value_pattern` with a literal prefix) — `rbw generate` can't produce a fixed prefix. Capture
those via ManualProvider (`rotate` + `kind: manual`). If a `generate` entry declares a
`value_pattern` its output can't satisfy, mint hard-errors rather than ship the wrong format.

## Omada controller password rotation (`omada_password` consumer, PAN-901)

Rotates an Omada SDN controller user's password via API. Pairs the shipped `generate`
provider with an `omada_password` consumer + `omada_login` verifier.

```yaml
provider: { kind: generate, generate_recipe: random, length: 32 }
consumers:
- kind: vw_entry            # FIRST — durable vault write (vault-before-push)
  vw_item_name: omada-svc-readonly
- kind: omada_password      # AFTER vw_entry — push to controller
  omada_base_url: https://192.168.0.241:8043
  omada_target_user: omada-svc-readonly
  omada_admin_key_ref: vw://omada-svc-admin   # API auth account (admin-rotates-other)
  verify:
    kind: omada_login        # log in with the new value → errorCode 0
    omada_base_url: https://192.168.0.241:8043
    omada_target_user: omada-svc-readonly
```

**Safety invariants:**
- **vault-before-push (schema-enforced):** an `omada_password` consumer MUST be preceded by a
  `vw_entry` consumer. An Omada password is single-valued — a half-rotation is a *lockout*, not
  recoverable corruption. Writing vault first means a push failure leaves vault-new / Omada-old
  (account still works with the old password, vault fixable from history) — never a lockout.
- **operator-gated:** secrets with an `omada_password` consumer are excluded from
  `rotate-due --auto` regardless of provider kind, until one supervised live rotation proves the
  write path.
- **admin-rotates-other only (v1):** rotate svc-readonly authenticating as svc-admin. Self-rotation
  of the admin account (auth cred == value being changed) stays ManualProvider — highest lockout risk.
- **write-path caveat:** if the Admin role can't modify users (Owner-only), the PATCH fails cleanly
  (recoverable per vault-before-push) and the account must stay ManualProvider.

## State machine (Phase 3)

```
pending → created → distributed → verified → revoked → done
                                                       │
                                          on fail  → stuck
```

- **State file:** `tools/rotator/.state/<name>.json` (gitignored, no secret values)
- **Lock:** `tools/rotator/.state/<name>.lock` (flock, per-secret, non-blocking)
- **Local provider:** `revoke` is a no-op — the sops overwrite IS the revoke.

## Phase scope

- ✅ Phase 2 — schema + read-only CLI + audit subcommands
- ✅ Phase 3 — local provider + sops/manual consumers + noop/http verifiers + state machine + flock + manifest stamping
- ✅ Phase 4 — saas-cloudflare provider + gitlab-ci-var + render-env consumers + cf-token-verify / gitlab-var-present / render-env-present verifiers (mocked-CI green; live E2E pending operator setup)
- ⛔ Phase 5+ — multi-channel notify, bulk migrate Tier 2, pre-commit hook, break-glass drill, v0.1.0 tag

## TypeSafe blast-radius review (report-only, Target 5)

`secret_rotator/typesafe_blast_radius.py` adds an **opt-in, report-only** TypeSafe
judgment that classifies a secret's consumer inventory into a bounded blast-radius
category for operator review. It is **disabled by default** and never mutates
anything: no rotation, mint, abort, provider, consumer, or verifier is touched.

```bash
# Deterministic blockers only — no network, no TypeSafe:
secret-rotate audit blast-radius <name>

# With the advisory TypeSafe judgment (still opt-in + gated + fail-closed):
TYPESAFE_ROTATOR_BLAST_RADIUS=live \
TYPESAFE_API_KEY=<key> \
secret-rotate audit blast-radius <name> --typesafe
```

The command never instantiates a mutation engine. Exit codes: 1 for unknown
secret, blocked advisory, or missing key; 0 for deterministic-only or advisory
pass. The requested `--typesafe` path is live by default; set
`TYPESAFE_ROTATOR_BLAST_RADIUS=off` for a deterministic-only maintenance run.

Behavior:

- Sends only bounded, value-free metadata (provider/consumer/verifier kinds and
  counts, source-of-truth presence) to `https://api.typesafe.ai/v1/systemone`.
  Names, vault references, paths, URLs, hosts, notes, dates, and values never
  leave the process.
- Outcomes: `safe_to_stage`, `stage_and_verify`, `manual_rollout_required`,
  `blocked`. Advisory only — the answer can never authorize or trigger a rotation.
- Deterministic blockers (`missing_provider`, `no_consumers`, `manual_consumer`,
  `missing_verifier`, `incomplete_or_untrusted_inventory`) are evaluated first and
  prevent any network request; a blocker forces `blocked` (or
  `manual_rollout_required` for a manual consumer on trusted inventory).
- Fails closed on missing API key, timeout, network errors, malformed JSON,
  wrong answer type, unknown choice, incomplete/invalid probability map,
  non-finite values, invalid range/sum, and confidence < 0.80.
- Results carry a one-way `input_sha256` of the normalized inventory and
  latency; raw inventory, prompts, keys, and model responses are never logged.

## Tests

```bash
pytest tools/rotator/tests/ -v
```

## Phase 5+ roadmap

See design doc §10. Multi-channel notify → bulk migrate inventory (Phase 6, sequenced **before** Phase 5 per 2026-05-01 user direction) → audit + pre-commit → break-glass drill → v0.1.0 tag.

## Provider / consumer / verifier matrix (Phase 4)

| Surface | Kind | File |
|---------|------|------|
| provider | `local` | `secret_rotator/providers/local.py` (legacy — existing entries) |
| provider | `generate` | `secret_rotator/providers/generate.py` (PAN-896 — canonical mint via `rbw generate`) |
| provider | `saas-cloudflare` | `secret_rotator/providers/cloudflare.py` |
| provider | `saas-oci` | `secret_rotator/providers/oci.py` |
| consumer | `sops` | `secret_rotator/consumers/sops_consumer.py` |
| consumer | `manual` | `secret_rotator/consumers/manual.py` |
| consumer | `gitlab-ci-var` | `secret_rotator/consumers/gitlab_ci_var.py` |
| consumer | `ssh_docker_login` | `secret_rotator/consumers/ssh_docker_login.py` |
| consumer | `render-env` | `secret_rotator/consumers/render_env.py` |
| verifier | `noop` | `secret_rotator/verifiers/noop.py` |
| verifier | `http_200` | `secret_rotator/verifiers/http.py` |
| verifier | `cf-token-verify` | `secret_rotator/verifiers/cf.py` |
| verifier | `gitlab-var-present` | `secret_rotator/verifiers/gitlab.py` |
| verifier | `render-env-present` | `secret_rotator/verifiers/render.py` |

### Google credentials

`saas-google-api-key` uses the Google API Keys API (`apikeys.googleapis.com`)
to create a project-scoped replacement and delete the prior resource after
consumers and verification succeed. It uses OAuth ADC with the
`cloud-platform` scope; configure `provider.google_project_id` directly or as
`env://VAR` (the PSI manifest uses `GOOGLE_PSI_PROJECT_ID`) and restrict
`google_api_targets` to the required API. No live rotation is performed by
tests or documentation changes.

Google OAuth client secrets remain `saas-google-oauth`/manual: Google exposes
OAuth client configuration, but not a supported API Keys-style create/delete
lifecycle for OAuth client secrets. Keep the existing supervised console flow
and vault-before-consumer ordering; do not treat the new API-key provider as
an OAuth replacement.
