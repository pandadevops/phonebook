"""Consumer plugins. Phase 3: `sops` + `manual`; Phase 4: `gitlab-ci-var` + `render-env`; Phase 6.5: `file` + `ssh_env`. PAN-920: `n8n_credential` retired — public API redacts the `data` field on GET, so read-modify-write would blank credentials."""
from __future__ import annotations

from typing import Protocol

from secret_rotator.schema import Consumer


class ConsumerProtocol(Protocol):
    def apply(self, consumer: Consumer, new_value: str, dry_run: bool = False) -> tuple[str, str]:
        """Apply new_value to consumer. Return (status, target_label).

        status ∈ {"ok", "fail", "skipped"}. target_label is non-secret
        descriptor for state-file tracking.
        """
        ...


def get_consumer(kind: str) -> ConsumerProtocol:
    if kind == "sops":
        from secret_rotator.consumers.sops_consumer import SopsConsumer

        return SopsConsumer()
    if kind == "manual":
        from secret_rotator.consumers.manual import ManualConsumer

        return ManualConsumer()
    if kind == "gitlab-ci-var":
        from secret_rotator.consumers.gitlab_ci_var import GitlabCiVarConsumer

        return GitlabCiVarConsumer()
    if kind == "render-env":
        from secret_rotator.consumers.render_env import RenderEnvConsumer

        return RenderEnvConsumer()
    if kind == "file":
        from secret_rotator.consumers.file import FileConsumer

        return FileConsumer()
    if kind == "ssh_env":
        from secret_rotator.consumers.ssh_env import SshEnvConsumer

        return SshEnvConsumer()
    if kind == "glab_auth":
        from secret_rotator.consumers.glab_auth import GlabAuthConsumer

        return GlabAuthConsumer()
    if kind == "n8n_credential":
        # PAN-920: retired 2026-06-01. n8n public API GET /credentials/:id
        # returns metadata only — no `data` field — so a read-modify-write
        # would blank the credential. Manifest entries using this kind must
        # convert to manual rotation (n8n UI → Credentials → re-create) or
        # to a different consumer kind that talks to the n8n SQLite DB
        # directly (out-of-scope for now; tracked in PAN-345 backlog).
        raise ValueError(
            "n8n_credential consumer retired (PAN-920): n8n public API "
            "redacts `data` on GET, read-modify-write blanks the credential. "
            "Convert manifest entry to manual rotation."
        )
    if kind == "sqlite_field":
        from secret_rotator.consumers.sqlite_field import SqliteFieldConsumer

        return SqliteFieldConsumer()
    if kind == "ssh_json_field":
        from secret_rotator.consumers.ssh_json_field import SshJsonFieldConsumer

        return SshJsonFieldConsumer()
    if kind == "ssh_docker_login":
        from secret_rotator.consumers.ssh_docker_login import SshDockerLoginConsumer

        return SshDockerLoginConsumer()
    if kind == "docker_mailserver_account":
        from secret_rotator.consumers.docker_mailserver_account import DockerMailserverAccountConsumer

        return DockerMailserverAccountConsumer()
    if kind == "docker_mailserver_relay":
        from secret_rotator.consumers.docker_mailserver_relay import DockerMailserverRelayConsumer

        return DockerMailserverRelayConsumer()
    if kind == "vw_entry":
        from secret_rotator.consumers.vw_entry import VwEntryConsumer

        return VwEntryConsumer()
    if kind == "rotation_log":
        from secret_rotator.consumers.rotation_log import RotationLogConsumer

        return RotationLogConsumer()
    if kind == "gitlab_runner_config":
        from secret_rotator.consumers.gitlab_runner_config import GitlabRunnerConfigConsumer

        return GitlabRunnerConfigConsumer()
    if kind == "keychain":
        from secret_rotator.consumers.keychain import KeychainConsumer

        return KeychainConsumer()
    if kind == "cf_tunnel_creds_json":
        from secret_rotator.consumers.cf_tunnel_creds_json import CfTunnelCredsJsonConsumer

        return CfTunnelCredsJsonConsumer()
    if kind == "cf_tunnel_creds_json_portainer":
        from secret_rotator.consumers.cf_tunnel_creds_json_portainer import (
            CfTunnelCredsJsonPortainerConsumer,
        )

        return CfTunnelCredsJsonPortainerConsumer()
    if kind == "nut_cred":
        from secret_rotator.consumers.nut_cred import NutCredConsumer

        return NutCredConsumer()
    if kind == "omada_password":
        from secret_rotator.consumers.omada_password import OmadaPasswordConsumer

        return OmadaPasswordConsumer()
    if kind == "git_credentials":
        from secret_rotator.consumers.git_credentials import GitCredentialsConsumer

        return GitCredentialsConsumer()
    if kind == "cf_worker_secret":
        from secret_rotator.consumers.cf_worker_secret import CfWorkerSecretConsumer

        return CfWorkerSecretConsumer()
    if kind == "gitlab_webhook":
        from secret_rotator.consumers.gitlab_webhook import GitlabWebhookConsumer

        return GitlabWebhookConsumer()
    if kind == "vault_kv":
        from secret_rotator.consumers.vault_kv import VaultKvConsumer

        return VaultKvConsumer()
    raise NotImplementedError(
        f"Consumer kind '{kind}' not implemented yet. "
        f"See docs/security/secret-rotator-design.md §10 for roadmap."
    )
