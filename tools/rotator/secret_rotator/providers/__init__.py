# SPDX-License-Identifier: Apache-2.0
"""Provider plugins and unified capability registry."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Protocol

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


@dataclass(frozen=True)
class ProviderSpec:
    kind: str
    auto_capable: bool
    manual: bool
    factory: Callable[[], ProviderProtocol]


def _make_local() -> ProviderProtocol:
    from secret_rotator.providers.local import LocalProvider
    return LocalProvider()


def _make_generate() -> ProviderProtocol:
    from secret_rotator.providers.generate import GeneratorProvider
    return GeneratorProvider()


def _make_google_api_key() -> ProviderProtocol:
    from secret_rotator.providers.google_api_key import GoogleApiKeyProvider
    return GoogleApiKeyProvider()


def _make_cloudflare() -> ProviderProtocol:
    from secret_rotator.providers.cloudflare import CloudflareProvider
    return CloudflareProvider()


def _make_cf_tunnel() -> ProviderProtocol:
    from secret_rotator.providers.cf_tunnel import CfTunnelTokenProvider
    return CfTunnelTokenProvider()


def _make_gitlab() -> ProviderProtocol:
    from secret_rotator.providers.gitlab import GitlabPatProvider
    return GitlabPatProvider()


def _make_gitlab_runner() -> ProviderProtocol:
    from secret_rotator.providers.gitlab import GitlabRunnerTokenProvider
    return GitlabRunnerTokenProvider()


def _make_anthropic_admin() -> ProviderProtocol:
    from secret_rotator.providers.anthropic import AnthropicAdminProvider
    return AnthropicAdminProvider()


def _make_anthropic_managed() -> ProviderProtocol:
    from secret_rotator.providers.anthropic import AnthropicManagedProvider
    return AnthropicManagedProvider()


def _make_render_admin() -> ProviderProtocol:
    from secret_rotator.providers.render import RenderAdminProvider
    return RenderAdminProvider()


def _make_resend() -> ProviderProtocol:
    from secret_rotator.providers.resend import ResendProvider
    return ResendProvider()


def _make_portainer() -> ProviderProtocol:
    from secret_rotator.providers.portainer import PortainerProvider
    return PortainerProvider()


def _make_oci() -> ProviderProtocol:
    from secret_rotator.providers.oci import OciAuthTokenProvider
    return OciAuthTokenProvider()


def _make_postgres() -> ProviderProtocol:
    from secret_rotator.providers.postgres import SshPostgresProvider
    return SshPostgresProvider()


def _make_manual() -> ProviderProtocol:
    from secret_rotator.providers.manual_provider import ManualProvider
    return ManualProvider()


PROVIDER_REGISTRY: dict[str, ProviderSpec] = {
    "local": ProviderSpec("local", auto_capable=True, manual=False, factory=_make_local),
    "generate": ProviderSpec("generate", auto_capable=True, manual=False, factory=_make_generate),
    "saas-cloudflare": ProviderSpec("saas-cloudflare", auto_capable=True, manual=False, factory=_make_cloudflare),
    "saas-google-api-key": ProviderSpec("saas-google-api-key", auto_capable=True, manual=False, factory=_make_google_api_key),
    "saas-cf-tunnel": ProviderSpec("saas-cf-tunnel", auto_capable=True, manual=False, factory=_make_cf_tunnel),
    "saas-gitlab": ProviderSpec("saas-gitlab", auto_capable=True, manual=False, factory=_make_gitlab),
    "saas-gitlab-runner": ProviderSpec("saas-gitlab-runner", auto_capable=True, manual=False, factory=_make_gitlab_runner),
    "saas-anthropic-admin": ProviderSpec("saas-anthropic-admin", auto_capable=True, manual=False, factory=_make_anthropic_admin),
    "saas-anthropic-managed": ProviderSpec("saas-anthropic-managed", auto_capable=True, manual=False, factory=_make_anthropic_managed),
    "saas-render-admin": ProviderSpec("saas-render-admin", auto_capable=True, manual=False, factory=_make_render_admin),
    "saas-resend": ProviderSpec("saas-resend", auto_capable=True, manual=False, factory=_make_resend),
    "saas-oci": ProviderSpec("saas-oci", auto_capable=True, manual=False, factory=_make_oci),
    "saas-portainer": ProviderSpec("saas-portainer", auto_capable=True, manual=False, factory=_make_portainer),
    "ssh-postgres": ProviderSpec("ssh-postgres", auto_capable=False, manual=False, factory=_make_postgres),
    **{
        k: ProviderSpec(k, auto_capable=False, manual=True, factory=_make_manual)
        for k in sorted(MANUAL_PROVIDER_KINDS)
    },
}

SUPPORTED_PROVIDER_KINDS: frozenset[str] = frozenset(PROVIDER_REGISTRY.keys())
AUTO_CAPABLE_PROVIDER_KINDS: frozenset[str] = frozenset(
    k for k, spec in PROVIDER_REGISTRY.items() if spec.auto_capable
)


def get_provider(kind: str) -> ProviderProtocol:
    """Resolve provider plugin by kind via unified PROVIDER_REGISTRY."""
    spec = PROVIDER_REGISTRY.get(kind)
    if spec is not None:
        return spec.factory()
    raise NotImplementedError(
        f"Provider kind '{kind}' not implemented yet. "
        f"See docs/MANIFEST_SCHEMA.md for supported providers."
    )
