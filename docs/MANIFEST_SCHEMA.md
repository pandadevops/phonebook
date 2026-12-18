# `secrets-manifest.yaml` Schema Reference

`secrets-manifest.yaml` is the value-free declarative inventory consumed by both `phonebook` and `secret-rotate`. Enable live YAML autocomplete and validation in VS Code, Cursor, Zed, or Neovim (`yaml-language-server`) by adding this header at line 1 of your manifest:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/<org>/phonebook/main/schemas/secrets-manifest.schema.json
schema_version: 2
secrets: []
```

(For local checkouts, point `$schema` at `./schemas/secrets-manifest.schema.json` or `/path/to/phonebook/schemas/secrets-manifest.schema.json`.)

---

## Top-Level Structure

| Field | Type | Default | Description |
|---|---|---|---|
| `schema_version` | `integer` (`1` or `2`) | `2` | Schema contract version. Version `2` enforces the source-of-truth invariant as a hard error on non-canary, non-manual entries. |
| `secrets` | `list[Secret]` | *(required)* | Ordered list of credential declarations. |

---

## `Secret` Entry Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | `string` | *(required)* | Canonical kebab-case key resolved by `phonebook find` and targeted by `phonebook use` / `secret-rotate`. |
| `owner` | `string` | `""` | Responsible team or operator handle. |
| `classification` | `api \| s2s \| smtp \| infra-admin \| master \| db` | `"api"` | Risk and usage classification rendered into `PHONEBOOK.md`. |
| `provider` | `Provider` | *(required)* | Upstream issuer or generator (`generate`, `manual`, `saas-*`, `ssh-postgres`, etc.). |
| `locations` | `list[Location]` | `[]` | Storage & runtime presence index used by `phonebook use`, `where`, `list`, and `coverage`. |
| `consumers` | `list[Consumer]` | *(required)* | **Ordered** distribution targets executed during `mint` / `rotate`. Durable vault/SOPS consumers (`vw_entry`, `sops`) must appear **before** live push consumers. |
| `rotation` | `Rotation` | `{cadence_days: 90, grace_period_sec: 600}` | Rotation schedule (`cadence_days`) and modeled overlap window (`grace_period_sec`). |
| `last_rotated` | `YYYY-MM-DD \| null` | `null` | Date of last completed rotation (`status`: `never`, `current`, `warn` <= 14d, `overdue` < 0d). |
| `last_verified` | `YYYY-MM-DD \| null` | `null` | Date verifiers last confirmed the credential. |
| `revoked_at` | `YYYY-MM-DD \| null` | `null` | Date prior key material was revoked. |
| `next_review` | `YYYY-MM-DD \| null` | `null` | Optional manual governance review date. |
| `canary` | `boolean` | `false` | Marks synthetic test/drill credentials (exempt from production source-of-truth hard-errors). |
| `notes` | `string` | `""` | Value-free operational context. **Never** place credentials or unredacted tokens here. |

---

## `Location` Object (`locations[]`)

Declares where a secret exists for `phonebook` discovery and local `stdin` injection. Built-in default source-of-truth formats are **Vaultwarden/Bitwarden (`rbw`)** and **SOPS (`sops`)**.

| Field | Required For `format` | Description |
|---|---|---|
| `host` | *(all)* | Host slug (e.g. `mac`, `linux-workstation`, `pi5`, `ci`, `prod-app-01`). |
| `format` | *(all)* | `rbw`, `sops`, `env_var`, `flat_file`, `json_field`, `ssh_key`, `n8n_credential`, `cf_worker_secret`, `keychain`, `gitlab_ci_var`, `sqlite_field`, `git_credentials`. |
| `role` | *(all)* | `source_of_truth` (authoritative reader for `phonebook use`) or `consumer` (deployed copy). |
| `vault_item` | `rbw` | Exact Bitwarden/Vaultwarden item name read via `rbw get --field password`. |
| `path` | `sops`, `flat_file`, `json_field`, `ssh_key` | Relative or `~`-expanded file path (`secrets/app.sops.yaml`). |
| `key` | `sops`, `json_field` | Field/key path inside the encrypted YAML or JSON document. |
| `var` | `env_var` | Declared environment variable name checked by `phonebook coverage`. *(Must not pair an `ssh_key` location with a `HOST`/`HOSTNAME` env var.)* |
| `script`, `binding` | `cf_worker_secret` | Cloudflare Worker script and secret binding name. |
| `n8n_credential_id` | `n8n_credential` | Metadata ID of the n8n credential entry. |

---

## `Provider` Object (`provider`)

| Field | Used By | Description |
|---|---|---|
| `kind` | *(all)* | e.g. `generate`, `manual`, `saas-cloudflare`, `saas-cf-tunnel`, `saas-gitlab`, `saas-gitlab-runner`, `saas-google-api-key`, `saas-anthropic-admin`, `saas-anthropic-managed`, `saas-render-admin`, `saas-resend`, `saas-oci`, `saas-portainer`, `ssh-postgres`. |
| `generate_recipe` | `generate` | `random` (full symbols), `alphanum`, `numeric`, `passphrase` (`length` = words), or `nonconfusables`. |
| `length` | `generate`, `local` | Character length (or word count for `passphrase`; default `32`). |
| `admin_key_ref` | `saas-*`, `manual` | Reference to admin API credential (`vw://<item>` or `env://<VAR>`). |
| `key_name` | `generate`, `saas-*` | Upstream label/prefix for newly minted tokens. |
| `policy_template` | `saas-cloudflare` | Path to JSON token permission policy relative to manifest repo root. |
| `google_project_id`, `google_api_targets` | `saas-google-api-key` | GCP project ID (or `env://VAR`) and restricted API service targets. |

---

## `Consumer` & `Verify` Objects (`consumers[]`)

Each consumer updates one target surface and may attach an inline `verify:` check:

```yaml
consumers:
  - kind: vw_entry
    vw_item_name: app-webhook-secret
  - kind: ssh_env
    host: deploy@app.example.internal
    ssh_key: ~/.ssh/id_ed25519_deploy
    env_path: /srv/app/.env
    env_var: WEBHOOK_SECRET
    # Optional template — keep `{value}` placeholder intact:
    # value_template: "postgresql://app:{value}@db.example.internal:5432/app"
    restart:
      - "docker compose -f /srv/app/docker-compose.yml up -d app"
    verify:
      kind: http_get
      url: https://app.example.internal/api/health
      headers:
        X-Webhook-Token: "{{ secret_value }}"
      expect_status: 200
  - kind: rotation_log
    log_path: docs/security/rotation-events.md
```

See [`tools/rotator/README.md`](../tools/rotator/README.md) for the complete 27-provider, 26-consumer, and 11-verifier catalog.
