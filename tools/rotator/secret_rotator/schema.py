# SPDX-License-Identifier: Apache-2.0
"""Pydantic schema for secrets-manifest.yaml.

Reference: docs/MANIFEST_SCHEMA.md.
"""
import os
import re
import warnings
from datetime import date
from typing import Annotated, Literal, Optional

from pydantic import BaseModel, Field, StringConstraints, field_validator, model_validator

HostSlug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]

VerifyKind = Literal[
    "http_200",          # GET URL, expect 200 (no auth)
    "http_get",          # GET URL with templated headers ({{ secret_value }}), expect status
    "graphql_me",        # POST URL with `{ me { id } }`, expect data.me.id non-null
    "aws_sts",           # `aws sts get-caller-identity`
    "anthropic_models",  # GET https://api.anthropic.com/v1/models, expect 200
    "dns_resolve",       # resolve hostname, expect record
    "noop",              # no-op (consumer-side write is implicit verify)
    "cf-token-verify",   # CF GET /user/tokens/verify with new bearer token
    "gitlab-var-present",# GitLab GET /projects/:id/variables/:key — masked, updated_at>=start
    "gitlab-var-drift",  # GitLab GET var value hash vs rbw SoT (or new_value) — read-only drift diff (PAN-1147)
    "render-env-present",# Render GET service env-vars — key present + non-empty
    "tg_get_me",         # Telegram getMe + identity binding (expect_bot_id) — PAN-477 guardrail
    "gitlab-pat-verify", # GitLab GET /personal_access_tokens/self, expect active=true
    "gitlab-runner-verify", # GitLab POST /runners/verify with runner token
    "omada_login",       # Omada: log in as target_user with new value, expect errorCode 0 (PAN-901)
]

ConsumerKind = Literal[
    "sops",              # write into sops-encrypted yaml
    "render",            # PATCH /v1/services/{id}/env-vars/{key}
    "render-env",        # full Render env-var GET→swap→PATCH (Phase 4)
    "gitlab-ci-var",     # PUT /api/v4/projects/:id/variables/:key (Phase 4)
    "ssh_env",           # ssh+stdin pipe into remote .env (legacy bws-propagate)
    "glab_auth",         # re-sync glab CLI config via `glab auth login --stdin` (hidden consumer)
    "n8n_credential",    # RETIRED PAN-920 — public API GET redacts `data`; dispatcher raises. Retained for Location.format use only.
    "file",              # local-file line replace KEY=VALUE; env_var unset → raw whole-file (0600)
    "manual",            # human action required (UI-only providers)
    "vw_entry",          # update VW item via rbw / VW REST (PAN-480)
    "rotation_log",      # append structured md block to rotation-events.md (PAN-481)
    "gitlab_runner_config", # update [[runners]] token = "..." line by id in config.toml
    "keychain",          # macOS Keychain (security add-internet-password / add-generic-password)
    "cf_tunnel_creds_json", # write CF Tunnel creds.json (decode connector token → JSON file) — SSH-based
    "cf_tunnel_creds_json_portainer", # same payload via Portainer API for hosts that can't be SSH'd (Synology .240) — finding #6
    "nut_cred",          # rotate NUT cred across upsd.users + upsmon.conf (PAN-693)
    "omada_password",    # PATCH Omada controller user password via API (PAN-901). MUST be ordered AFTER vw_entry (vault-before-push).
    "git_credentials",   # write line to remote ~/.git-credentials via SSH+stdin (PAN-954). Match by (scheme, user, host).
    "sqlite_field",      # UPDATE json_set on a SQLite column row over SSH (PAN-845). Use case: Kuma notification.config.
    "cf_worker_secret",  # PUT a CF Worker secret binding via API (PAN-1016). MUST be ordered AFTER vw_entry (vault-before-push).
    "gitlab_webhook",    # PUT GitLab project webhook token via API (PAN-1090, subsumes services/herb-court/reconcile.py).
    "vault_kv",          # PUT/PATCH a field in a HashiCorp Vault KV-v2 secret via HTTP API (PAN-1106).
    "ssh_json_field",    # set one top-level key in a remote JSON cache file over SSH+stdin (PAN-1113). Original use case (artemis tg-skill-router HTTP-receiver secrets.json) decommissioned 2026-06-25; consumer kept generic.
    "ssh_docker_login",  # atomically replace remote Docker registry auth over SSH+stdin, then verify with a pull.
    "docker_mailserver_account", # update existing DMS mailbox password over SSH+stdin
    "docker_mailserver_relay", # update DMS Postfix SASL relay mapping over SSH+stdin
]

ProviderKind = Literal[
    "local",             # rotator generates the value (random) — LEGACY, retained for existing 7 entries
    "generate",          # net-new mint via `rbw generate` (CSPRNG + recipe presets) — PAN-896, canonical forward path
    "manual",            # generic human-driven rotation (e.g. psql ALTER USER, dashboard)
    "saas-anthropic",    # Anthropic Admin API
    "saas-render",       # consumer-only (Render doesn't issue rotatable keys)
    "saas-cloudflare",   # CF Tokens API + service-tokens rotate endpoint
    "saas-aws",          # IAM access key two-key strategy
    "saas-gcp",          # service account key create/delete
    "saas-oci",          # auth-token / api-key
    "saas-linear",       # UI-only revoke (manual provider)
    "saas-google-oauth", # UI-only (manual provider)
    "saas-google-api-key", # Google API Keys API lifecycle
    "saas-telegram",     # @BotFather (manual provider)
    "saas-n8n",          # UI-only API key (manual provider)
    "saas-openai",       # OpenAI dashboard (manual provider)
    "saas-bitbucket",    # placeholder
    "saas-github",       # GitHub PAT
    "saas-gitlab",       # GitLab CE PAT (POST/DELETE /personal_access_tokens)
    "saas-gitlab-runner",# GitLab runner auth-token (POST /runners/:id/reset_authentication_token)
    "saas-cf-tunnel",    # Cloudflare Tunnel connector token (rotate_credentials + GET /token)
    "saas-anthropic-admin", # Anthropic Admin API key lifecycle (POST/POST-inactive)
    "saas-anthropic-managed", # Hybrid — operator captures new key (Admin API has no create endpoint), provider distributes + disables old via Admin API
    "saas-render-admin", # Render owner-scoped PAT lifecycle (POST/DELETE)
    "saas-resend",       # Resend API-key lifecycle (POST/DELETE /api-keys; admin = full-access key)
    "saas-sentry",       # Sentry user auth token (UI-only create, manual provider) — PAN-831
    "saas-portainer",    # Portainer EE personal access token (admin-auth → POST/DELETE /users/{uid}/tokens)
    "saas",              # Generic SaaS phonebook entry (no automated rotation; documentation only)
    "ssh-postgres",      # Postgres user pw rotation via SSH + psycopg2 (ALTER ROLE)
]

Classification = Literal["api", "s2s", "smtp", "infra-admin", "master", "db"]

Charset = Literal["alphanum", "ascii", "hex", "base64"]


class Verify(BaseModel):
    kind: VerifyKind
    url: Optional[str] = None
    method: str = "GET"
    headers: dict[str, str] = Field(default_factory=dict)  # values may template '{{ secret_value }}'
    body: Optional[str] = None  # POST/PUT body; may template '{{ secret_value }}'. PAN-797.
    expect_status: int = 200
    expect_code: Optional[int] = None  # YAML alias; if set, overrides expect_status
    timeout_sec: int = 30  # PAN-836: bumped 10→30 — PSI runPagespeed needs 10-25s, default must cover slow real verifiers
    token_ref: Optional[str] = None            # vw://item | bare vault name | env://VAR — verifier auth
    # Identity binding (PAN-477) — verifier-specific expected attribute.
    # Used by tg_get_me to assert the rotated token belongs to a specific bot.
    # Add sibling fields per verifier as needed (expect_user, expect_kid, etc).
    expect_bot_id: Optional[int] = None
    expected_user: Optional[str] = None        # gitlab-pat-verify identity binding
    cf_account_id: Optional[str] = None       # cf-token-verify account-token endpoint
    # omada_login (PAN-901) — log in as this user with the new value to confirm rotation.
    omada_base_url: Optional[str] = None       # e.g. https://192.168.0.241:8043
    omada_target_user: Optional[str] = None    # username whose new password we verify
    # gitlab-var-drift (PAN-1147) — compare the stored GitLab var value against
    # the rbw SoT when running standalone (drift-check CLI, new_value=None).
    # Applied through the consumer value_template before hashing when set.
    sot_vault_ref: Optional[str] = None        # rbw item (vw:// prefix tolerated)
    value_template: Optional[str] = None       # same semantics as consumer.value_template

    def status_target(self) -> int:
        return self.expect_code if self.expect_code is not None else self.expect_status


class Consumer(BaseModel):
    kind: ConsumerKind
    # Render (legacy + new render-env both reuse these)
    service_id: Optional[str] = None
    env_var: Optional[str] = None
    # ssh_env
    host: Optional[str] = None
    ssh_key: Optional[str] = None
    env_path: Optional[str] = None
    # ssh_json_field (PAN-1113) — set one top-level key in a remote JSON file
    json_path: Optional[str] = None    # remote JSON file path (e.g. ~/.cache/tg-skill-router/secrets.json)
    json_field: Optional[str] = None   # top-level key to set to the rotated value
    # ssh_docker_login — stage Docker auth in a temporary config, verify an
    # authenticated pull, then atomically install config.json. The password is
    # SSH stdin only; registry/username/image are non-secret command metadata.
    docker_registry: Optional[str] = None
    docker_username_ref: Optional[str] = None  # vw://item[#username] | env://VAR
    docker_verify_image: Optional[str] = None
    docker_config_path: Optional[str] = None
    # PAN-815 — render new value into a larger string before writing to env_path.
    # Placeholder is the literal `{value}`. Used for URL-embedded credentials
    # (e.g. DATABASE_URL=postgresql://user:{value}@host:port/db) where the env
    # var holds a whole connection string, not just the secret.
    value_template: Optional[str] = None
    # sops
    sops_path: Optional[str] = None
    sops_field: Optional[str] = None
    # n8n_credential
    n8n_credential_id: Optional[str] = None
    n8n_credential_field: Optional[str] = None
    # manual
    instructions_url: Optional[str] = None
    # gitlab-ci-var
    gitlab_project_id: Optional[int] = None
    gitlab_var_key: Optional[str] = None
    gitlab_var_environment_scope: Optional[str] = None
    # gitlab_runner_config
    gitlab_runner_id: Optional[int] = None
    # Match [[runners]] block by `name = "<desc>"` instead of `id = <n>` —
    # required for re-register provider (finding #4), which mints a new
    # runner id per rotation. When both id and description are set,
    # description takes precedence (id becomes stale post-re-register).
    gitlab_runner_description: Optional[str] = None
    # gitlab_webhook (PAN-1090) — rotate GitLab project webhook token field
    # via PUT /api/v4/projects/<path>/hooks/<id>. Reuses `token_ref` (above) for
    # the admin PAT vault reference (same pattern as gitlab-ci-var consumer).
    gitlab_webhook_id: Optional[int] = None              # GitLab webhook id (int)
    gitlab_webhook_project_path: Optional[str] = None    # e.g. pandadevops/claude-config (url-encoded by consumer)
    gitlab_webhook_base_url: Optional[str] = None        # defaults to https://gitlab.pandaops.dev
    # keychain
    keychain_service: Optional[str] = None
    keychain_account: Optional[str] = None
    keychain_kind: Optional[str] = None     # "internet" (default) | "generic"
    keychain_label: Optional[str] = None
    # cf_tunnel_creds_json_portainer (finding #6) — write creds.json into a container
    # via Portainer API + restart, for hosts where SSH is intentionally blocked
    # (Synology .240). Distinct from saas-portainer PROVIDER fields (admin pw +
    # username) — these are consumer-level for the X-API-Key + endpoint targeting.
    portainer_base_url: Optional[str] = None         # e.g. https://192.168.0.240:9000
    portainer_endpoint_id: Optional[int] = None      # Portainer endpoint (environment) id
    portainer_container_name: Optional[str] = None   # container name (resolved → container id)
    portainer_api_key_ref: Optional[str] = None      # vw://item — X-API-Key, NOT admin pwd
    portainer_tls_verify: Optional[bool] = None      # default False (homelab self-signed)
    portainer_creds_path: Optional[str] = None       # in-container absolute path for creds.json
    # cf_tunnel_creds_json + ssh_env (when target needs root)
    use_sudo: bool = False
    masked: bool = True
    protected: bool = False
    # vw_entry
    vw_item_name: Optional[str] = None       # rbw item name (case-sensitive)
    vw_field: str = "password"               # password | notes | custom field
    vw_folder: Optional[str] = None
    # rotation_log
    log_file: Optional[str] = None           # path to md (e.g. docs/security/rotation-events.md)
    log_template: str = "default"            # template id; future: external templates
    # nut_cred (PAN-693) — rotate NUT cred across upsd.users + upsmon.conf
    nut_user: Optional[str] = None           # [user] in upsd.users + MONITOR username
    upsd_users_path: Optional[str] = None    # e.g. /etc/nut/upsd.users
    upsd_instcmds: Optional[str] = None      # admin users: instcmds = ALL
    upsd_actions: Optional[str] = None       # admin users: actions = SET
    upsd_upsmon_role: Optional[str] = None   # monitor users: upsmon primary|secondary
    upsmon_conf_path: Optional[str] = None   # e.g. /etc/nut/upsmon.conf
    upsmon_ups: Optional[str] = None         # MONITOR selector ups@host
    nut_pass_file: Optional[str] = None      # mirror raw value (e.g. /etc/nut/nut-admin-pass)
    nut_reload_server_cmd: Optional[str] = None   # default: sudo systemctl reload nut-server
    nut_reload_monitor_cmd: Optional[str] = None  # default: sudo systemctl reload nut-monitor
    # omada_password (PAN-901) — PATCH an Omada controller user's password via API.
    # MUST be ordered AFTER a vw_entry consumer (vault-before-push): the new value
    # is durably in vault before Omada is mutated, so a push failure is a recoverable
    # vault-new/Omada-old mismatch (account still works with old pw), never a lockout.
    omada_base_url: Optional[str] = None      # e.g. https://192.168.0.241:8043
    omada_target_user: Optional[str] = None   # username whose password to rotate (e.g. omada-svc-readonly)
    omada_admin_key_ref: Optional[str] = None # vw://<item> of the API auth account (e.g. vw://omada-svc-admin)
    # sqlite_field (PAN-845) — UPDATE a JSON path inside a column of a SQLite row.
    # Use case: Uptime Kuma's `notification.config` carries telegramBotToken inside
    # a JSON blob. Reuses host + ssh_key + restart from ssh_env block above.
    sqlite_db_path: Optional[str] = None         # e.g. /app/data/kuma.db (in-container path if docker_container set)
    docker_container: Optional[str] = None       # optional — run sqlite3 via `docker exec`
    sqlite_table: Optional[str] = None           # e.g. notification
    sqlite_key_column: Optional[str] = None      # e.g. name
    sqlite_key_value: Optional[str] = None       # e.g. PonetePilas Bot
    sqlite_value_column: Optional[str] = None    # column holding JSON, e.g. config
    sqlite_json_path: Optional[str] = None       # SQLite json_set path, e.g. $.telegramBotToken
    # `restart` field for post-write commands is already declared below for
    # ssh_env; sqlite_field reuses it.
    # git_credentials (PAN-954) — write line to remote ~/.git-credentials over SSH.
    # Line format: https://USER:TOKEN@HOST. Token piped via stdin (never argv).
    # Match key for in-place replace: (credential_scheme, credential_username, credential_url_host).
    # Reuses host + ssh_key + restart from ssh_env consumer block above.
    credential_path: Optional[str] = None        # remote path, e.g. /home/ubuntu/.git-credentials
    credential_url_host: Optional[str] = None    # e.g. gitlab.pandaops.dev
    credential_username: Optional[str] = None    # e.g. gitlab+deploy-token-4
    # cf_worker_secret (PAN-1016) — PUT a CF Worker secret binding. Closes the
    # wa-forward-secret gap where the panda-cron-triggers Worker copy went stale
    # on rotation (2026-05-30 → hourly 403s until manual sync 2026-06-09, PAN-1015).
    # MUST be ordered AFTER vw_entry (vault-before-push, omada precedent).
    script_name: Optional[str] = None            # CF Worker script name, e.g. panda-cron-triggers
    binding: Optional[str] = None                # secret binding name, e.g. WA_FORWARD_SECRET
    token_ref: Optional[str] = None              # env://VAR | vw://item | bare vault item name
    credential_scheme: str = "https"             # https (default) | http
    # Identity binding (PAN-477) — pre-flight refuses to overwrite a consumer
    # whose CURRENT value's identity does not match this expected attribute.
    # Engine pre-flight reads the current value, runs the provider's identity
    # probe (e.g. getMe), and compares. Mismatch → halt entire rotation.
    expected_bot_id: Optional[int] = None       # for telegram bot consumers
    expected_user: Optional[str] = None         # for gitlab/github user-bound tokens
    expected_kid: Optional[str] = None          # for JWT/OAuth where key id is in header
    # vault_kv (PAN-1106) — update a field in a HashiCorp Vault KV-v2 secret via HTTP API.
    # Token is resolved via vault_token_ref (env://VAR | vw://item | bare rbw item name).
    vault_addr: Optional[str] = None           # e.g. https://vault.example.com:8200
    vault_path: Optional[str] = None           # KV path without mount prefix, e.g. pandaops/anthropic-key
    vault_field: Optional[str] = None          # field name inside the secret, e.g. value
    vault_token_ref: Optional[str] = None      # env://VAR | vw://item | bare rbw vault item name
    vault_mount: Optional[str] = None          # KV-v2 mount name (default: "secret")
    vault_tls_verify: Optional[bool] = None    # default True; False for self-signed homelab CAs
    # docker_mailserver_account + docker_mailserver_relay
    # (docker_container is declared above in the sqlite_field block and shared)
    dms_sudo: bool = True                    # prefix remote `docker exec` with `sudo -n`
    mailbox: Optional[str] = None                # existing mailbox to update
    relay_path: Optional[str] = None             # remote path to postfix-sasl-password.cf
    relay_domain: Optional[str] = None           # relay auth domain / endpoint host
    relay_username: Optional[str] = None         # optional explicit SMTP AUTH username
    relay_vw_item_name: Optional[str] = None     # read username metadata from this rbw item
    # post-update
    restart: list[str] = Field(default_factory=list)
    verify: Optional[Verify] = None

    @field_validator("kind")
    @classmethod
    def _validate_kind_required_fields(cls, v, info):
        # Best-effort: full per-kind validation in Phase 3 with a discriminated union.
        return v


class Provider(BaseModel):
    kind: ProviderKind
    admin_key_ref: Optional[str] = None  # vw://item-name | env://VAR (Tier 1 lookup)
    key_name: Optional[str] = None
    length: int = 32
    charset: Charset = "base64"
    # PAN-896 — `generate` provider recipe. Maps to `rbw generate` flag presets.
    # length above doubles as the recipe length (char count, or WORD count when
    # recipe=passphrase via --diceware). rbw is the CSPRNG; the value flows
    # through the engine pipeline (stdout → consumers) like any other provider.
    generate_recipe: Optional[
        Literal["random", "alphanum", "numeric", "passphrase", "nonconfusables"]
    ] = None
    # saas-google-api-key
    google_project_id: Optional[str] = None
    google_api_targets: Optional[list[str]] = None
    # saas-cloudflare
    cf_account_id: Optional[str] = None
    policy_template: Optional[str] = None  # path to JSON, relative to repo root
    min_validity_sec: Optional[int] = None
    # manual provider input validation (Phase 6.5.1 — bad rotation 2026-05-01)
    min_length: Optional[int] = None       # floor on captured value length
    value_pattern: Optional[str] = None    # regex the captured value must match
    upstream_url: Optional[str] = None     # where to fetch new value (shown in pin dialog)
    # Identity binding for capture-time check (PAN-477).
    # ManualProvider with kind=saas-telegram uses expected_bot_id to call getMe
    # immediately after capture and refuse the value when bot id mismatches.
    expected_bot_id: Optional[int] = None
    expected_username: Optional[str] = None
    # saas-gitlab / saas-gitlab-runner
    gitlab_base_url: Optional[str] = None
    gitlab_user_id: Optional[int] = None       # admin endpoint when set
    gitlab_runner_id: Optional[int] = None     # OLD runner ID — DELETEd in revoke_old after re-register
    scopes: Optional[list[str]] = None         # ["api"], ["read_api"], etc
    expires_in_days: Optional[int] = None
    # saas-gitlab-runner re-register flow (finding #4 — /runners/<id>/reset_authentication_token
    # returns tokens that fail /runners/verify on current GitLab version). New pattern:
    # POST /user/runners → new id+token → DELETE /runners/<old_id> via revoke_old.
    gitlab_runner_type: Optional[str] = None         # "project_type" | "group_type" | "instance_type"
    gitlab_project_id: Optional[int] = None          # required for project_type
    gitlab_group_id: Optional[int] = None            # required for group_type
    gitlab_runner_description: Optional[str] = None  # human label (matches consumer's config.toml [[runners]] name)
    gitlab_runner_tags: Optional[list[str]] = None   # tag_list for /user/runners POST
    gitlab_runner_locked: bool = True                # default lock new project runners
    gitlab_runner_run_untagged: bool = False         # default require tags
    gitlab_runner_paused: bool = False               # mint as paused (optional)
    # saas-cf-tunnel
    cf_tunnel_id: Optional[str] = None
    # saas-render-admin
    render_owner_id: Optional[str] = None
    # saas-resend — optional verified-domain scoping for the minted sending key
    resend_domain_id: Optional[str] = None
    # saas-anthropic-managed — separate VW item holding the persistent Admin API key used for revoke calls (admin_key_ref points at the per-rotation captured value).
    revoke_admin_ref: Optional[str] = None
    # saas-portainer
    portainer_base_url: Optional[str] = None  # e.g. https://192.168.0.242:9000
    portainer_username: Optional[str] = None  # admin username; if absent, read from vault item's username field
    portainer_tls_verify: Optional[bool] = None  # default False (homelab self-signed)
    # saas-oci — OCI IAM auth-token lifecycle + OCIR validation. admin_key_ref
    # points at the durable VW item holding the current token; its username
    # field is used for OCIR login unless oci_username_ref is explicit.
    oci_profile: str = "DEFAULT"
    oci_auth: Optional[Literal["api_key", "security_token"]] = None
    oci_config_file: Optional[str] = None
    oci_user_id: Optional[str] = None
    oci_username_ref: Optional[str] = None
    oci_registry: Optional[str] = None
    oci_verify_image: Optional[str] = None
    # ssh-postgres — ALTER ROLE rotation via SSH + psycopg2
    pg_host: Optional[str] = None          # DB host IP / hostname
    pg_port: int = 5432
    pg_database: Optional[str] = None      # DB name
    pg_username: Optional[str] = None      # DB user to rotate
    pg_container: Optional[str] = None     # docker container to exec into (optional)
    pg_client_image: Optional[str] = None  # postgres client image fallback
    pg_ssh_host: Optional[str] = None      # SSH jump host (user@host)
    pg_ssh_key: Optional[str] = None       # path to SSH private key


# PAN-762 Location model — phonebook helper §6 R1.
# Forbidden field names: anything that could leak a secret value, secret length,
# or a UUID/path that lets an attacker oracle the secret (cf. spec §6 R1).
_FORBIDDEN_LOCATION_FIELDS = frozenset({
    "length", "char_class", "prefix", "suffix",
    "first4", "last4",
    "expires_at", "expires_at_iso", "expires_at_unix",
    "vault_uuid", "item_uuid",
    "value", "token", "secret", "password",
    "line", "line_number", "offset", "byte_offset",
    "banner", "version_string",
})


class Location(BaseModel):
    """A secret's location on the operator's fleet (PAN-762 step 7).

    A *Location* is a metadata-only descriptor: WHERE the secret lives, never
    WHAT the secret is. Forbidden-field validator blocks any input shape that
    would let the helper grow into a key-value oracle. Format/role constraints
    enforce the D4 invariant (Mac rbw|sops is the only allowed source_of_truth).

    NOTE: format=`keychain` is intentionally NOT permitted at the Location level.
    The D4 invariant from spec §6 R1 reserves source_of_truth to rbw|sops only;
    keychain entries are tracked via the `keychain` consumer kind in Secret.consumers,
    and the corresponding canonical location should be the sibling vw_entry consumer.
    """

    model_config = {"extra": "forbid"}

    host: HostSlug
    format: Literal["rbw", "sops", "env_var", "n8n_credential", "ssh_key", "flat_file", "json_field", "cf_worker_secret"]
    role: Literal["source_of_truth", "consumer", "cache"]
    vault_item: Optional[str] = None
    path: Optional[str] = None
    var: Optional[str] = None
    key: Optional[str] = None
    n8n_credential_id: Optional[str] = None
    # cf_worker_secret (PAN-1016) — CF Worker secret binding location.
    script: Optional[str] = None
    binding: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def _reject_forbidden(cls, data):
        if isinstance(data, dict):
            bad = set(data.keys()) & _FORBIDDEN_LOCATION_FIELDS
            if bad:
                raise ValueError(f"forbidden Location field(s): {sorted(bad)}")
        return data

    @model_validator(mode="after")
    def _format_field_consistency(self):
        f = self.format
        # Required-field checks per format.
        if f == "rbw" and not self.vault_item:
            raise ValueError("format=rbw requires vault_item")
        if f == "sops" and not (self.path and self.key):
            raise ValueError("format=sops requires path AND key")
        if f == "env_var" and not (self.path and self.var):
            raise ValueError("format=env_var requires path AND var")
        if f == "ssh_key" and not self.path:
            raise ValueError("format=ssh_key requires path")
        if f == "n8n_credential" and not self.n8n_credential_id:
            raise ValueError("format=n8n_credential requires n8n_credential_id")
        if f == "flat_file" and not self.path:
            raise ValueError("format=flat_file requires path")
        if f == "json_field" and not (self.path and self.key):
            raise ValueError("format=json_field requires path AND key")
        if f == "cf_worker_secret" and not (self.script and self.binding):
            raise ValueError("format=cf_worker_secret requires script AND binding")
        # Cross-format exclusivity.
        if self.vault_item is not None and f != "rbw":
            raise ValueError(f"vault_item only valid on format=rbw (got format={f})")
        if self.var is not None and f != "env_var":
            raise ValueError(f"var only valid on format=env_var (got format={f})")
        if self.n8n_credential_id is not None and f != "n8n_credential":
            raise ValueError(f"n8n_credential_id only valid on format=n8n_credential (got format={f})")
        if (self.script is not None or self.binding is not None) and f != "cf_worker_secret":
            raise ValueError(f"script/binding only valid on format=cf_worker_secret (got format={f})")
        return self


class Rotation(BaseModel):
    cadence_days: int = 90
    grace_period_sec: int = 600


class Secret(BaseModel):
    name: str
    owner: str = ""
    classification: Classification = "api"
    provider: Provider
    consumers: list[Consumer]
    rotation: Rotation = Field(default_factory=Rotation)
    last_rotated: Optional[date] = None
    last_verified: Optional[date] = None
    revoked_at: Optional[date] = None
    next_review: Optional[date] = None
    notes: str = ""
    # PAN-762 step 7 — phonebook helper fields.
    locations: list[Location] = Field(default_factory=list)
    consumers_doc: Optional[str] = None
    canary: bool = False

    def days_since_rotated(self, today: Optional[date] = None) -> Optional[int]:
        if self.last_rotated is None:
            return None
        today = today or date.today()
        return (today - self.last_rotated).days

    def days_until_due(self, today: Optional[date] = None) -> Optional[int]:
        d = self.days_since_rotated(today)
        if d is None:
            return None
        return self.rotation.cadence_days - d

    def status(self, today: Optional[date] = None) -> Literal["never", "current", "warn", "overdue"]:
        d = self.days_until_due(today)
        if d is None:
            return "never"
        if d < 0:
            return "overdue"
        if d <= 14:
            return "warn"
        return "current"


# PAN-762 step 7 — Manifest-level invariant helpers.
def _has_local_sot(secret, sot_host: Optional[str] = None) -> bool:
    """Return True if `secret` declares a durable rbw|sops source_of_truth.

    When `sot_host` (or env `PHONEBOOK_LOCAL_HOST`) is provided, restricts to
    that host; otherwise any valid host with format in {rbw, sops} and
    role=source_of_truth satisfies the invariant.
    """
    target_host = sot_host if sot_host is not None else os.environ.get("PHONEBOOK_LOCAL_HOST")
    return any(
        (target_host is None or location.host == target_host)
        and location.format in {"rbw", "sops"}
        and location.role == "source_of_truth"
        for location in secret.locations
    )


def _has_mac_sot(secret) -> bool:
    return _has_local_sot(secret, sot_host="mac")


def _ssh_key_paired_with_hostname_var(secret) -> Optional[str]:
    """Return offending var name when an ssh_key location and an env_var with
    HOST/HOSTNAME in its name coexist (reveals key↔host pairing). Else None."""
    has_ssh = any(location.format == "ssh_key" for location in secret.locations)
    if not has_ssh:
        return None
    for location in secret.locations:
        if (
            location.format == "env_var"
            and location.var
            and re.search(r"HOST|HOSTNAME", location.var, re.IGNORECASE)
        ):
            return location.var
    return None


class Manifest(BaseModel):
    schema_version: int = 1
    default_owner: str = ""
    host_aliases: dict[str, str] = Field(default_factory=dict)
    allowed_hosts: Optional[list[str]] = None
    secrets: list[Secret]

    @model_validator(mode="after")
    def _validate_locations_invariant(self):
        # Optional fleet allowlist check when manifest declares allowed_hosts.
        if self.allowed_hosts is not None:
            allowed = set(self.allowed_hosts)
            for s in self.secrets:
                for loc in s.locations:
                    if loc.host not in allowed:
                        raise ValueError(
                            f"secret={s.name}: location host={loc.host!r} not in allowed_hosts"
                        )
        # Pair check is hard-error in all schema versions.
        for s in self.secrets:
            paired = _ssh_key_paired_with_hostname_var(s)
            if paired is not None:
                raise ValueError(
                    f"secret={s.name}: ssh_key paired with env_var var={paired} "
                    f"(HOST/HOSTNAME) — reveals key↔host pairing"
                )
        # PAN-901 vault-before-push: an omada_password consumer mutates a live
        # single-valued credential. The new value MUST be durably in vault first,
        # so a vw_entry consumer MUST precede every omada_password consumer in the
        # ordered consumers[]. Otherwise a push failure with no vault write = lockout.
        for s in self.secrets:
            seen_vw = False
            for c in s.consumers:
                if c.kind == "vw_entry":
                    seen_vw = True
                elif c.kind == "omada_password" and not seen_vw:
                    raise ValueError(
                        f"secret={s.name}: omada_password consumer must be preceded by a "
                        f"vw_entry consumer (vault-before-push) — else a failed push with no "
                        f"vault write strands the credential (lockout). Reorder consumers[]."
                    )
        # SoT invariant: warn at v=1, hard-error at v>=2; canary entries exempt.
        # manual-provider secrets are operator-held by design (value pasted into
        # a UI the rotator cannot reach — e.g. Synology notification settings;
        # rotation = operator paste + revoke, tracked via rotation_log). No vault
        # SoT can exist, so the invariant cannot apply. Seen 2026-11-09: the
        # syno-services-resend-key manual entry hard-broke EVERY rotator command
        # (manifest parse failure) under schema v2.
        for s in self.secrets:
            if s.canary:
                continue
            if getattr(s.provider, "kind", None) == "manual":
                continue
            if not _has_local_sot(s):
                if self.schema_version >= 2:
                    raise ValueError(
                        f"secret={s.name}: no source_of_truth with format in rbw|sops"
                    )
                warnings.warn(
                    f"secret={s.name}: no source_of_truth with format "
                    f"in rbw|sops (schema_version=2 will hard-error)",
                    stacklevel=2,
                )
        return self

    def by_name(self, name: str) -> Optional[Secret]:
        for s in self.secrets:
            if s.name == name:
                return s
        return None

    def by_status(self, status: str, today: Optional[date] = None) -> list[Secret]:
        return [s for s in self.secrets if s.status(today) == status]
