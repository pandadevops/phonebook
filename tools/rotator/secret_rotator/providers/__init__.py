"""Provider plugins. Phase 3: `local`; Phase 4: `saas-cloudflare`; Phase 6.5: `manual` + saas-* (telegram/openai/anthropic/google-oauth/n8n/render)."""
from __future__ import annotations

from typing import Protocol

from secret_rotator.schema import Provider

MANUAL_PROVIDER_KINDS = frozenset({
    "manual",
    "saas-telegram",
    "saas-openai",
    "saas-anthropic",
    "saas-google-oauth",
    "saas-n8n",
    "saas-render",
})


class ProviderProtocol(Protocol):
    """All providers must implement these two ops.

    create_new_value() returns the new secret material (bytes/str). Caller
    must NEVER write this to logs, stdout, or state file.

    revoke_old(key_id) is invoked AFTER successful distribution + verify.
    For pure-local providers it is a no-op (sops overwrite IS the revoke).
    """

    def create_new_value(self, provider: Provider) -> tuple[str, str]:
        """Return (new_value, new_key_id). key_id is non-secret label."""
        ...

    def revoke_old(self, provider: Provider, old_key_id: str | None) -> None:
        ...


def get_provider(kind: str) -> ProviderProtocol:
    """Resolve provider plugin by kind. Phase 4: local, saas-cloudflare."""
    if kind == "local":
        from secret_rotator.providers.local import LocalProvider

        return LocalProvider()
    if kind == "generate":
        from secret_rotator.providers.generate import GeneratorProvider

        return GeneratorProvider()
    if kind == "saas-google-api-key":
        from secret_rotator.providers.google_api_key import GoogleApiKeyProvider

        return GoogleApiKeyProvider()
    if kind == "saas-cloudflare":
        from secret_rotator.providers.cloudflare import CloudflareProvider

        return CloudflareProvider()
    if kind == "saas-cf-tunnel":
        from secret_rotator.providers.cf_tunnel import CfTunnelTokenProvider

        return CfTunnelTokenProvider()
    if kind == "saas-gitlab":
        from secret_rotator.providers.gitlab import GitlabPatProvider

        return GitlabPatProvider()
    if kind == "saas-gitlab-runner":
        from secret_rotator.providers.gitlab import GitlabRunnerTokenProvider

        return GitlabRunnerTokenProvider()
    if kind == "saas-anthropic-admin":
        from secret_rotator.providers.anthropic import AnthropicAdminProvider

        return AnthropicAdminProvider()
    if kind == "saas-anthropic-managed":
        from secret_rotator.providers.anthropic import AnthropicManagedProvider

        return AnthropicManagedProvider()
    if kind == "saas-render-admin":
        from secret_rotator.providers.render import RenderAdminProvider

        return RenderAdminProvider()
    if kind == "saas-resend":
        from secret_rotator.providers.resend import ResendProvider

        return ResendProvider()
    if kind == "saas-portainer":
        from secret_rotator.providers.portainer import PortainerProvider

        return PortainerProvider()
    if kind == "saas-oci":
        from secret_rotator.providers.oci import OciAuthTokenProvider

        return OciAuthTokenProvider()
    if kind == "ssh-postgres":
        from secret_rotator.providers.postgres import SshPostgresProvider

        return SshPostgresProvider()
    if kind in MANUAL_PROVIDER_KINDS:
        from secret_rotator.providers.manual_provider import ManualProvider

        return ManualProvider()
    raise NotImplementedError(
        f"Provider kind '{kind}' not implemented yet. "
        f"See docs/security/secret-rotator-design.md §10 for roadmap."
    )
