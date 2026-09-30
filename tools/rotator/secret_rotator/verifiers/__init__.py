"""Verifier plugins. Phase 3 ships `noop` + `http_200`; Phase 4 adds
`cf-token-verify`, `gitlab-var-present`, `render-env-present`.

Other verify kinds (graphql_me, aws_sts, anthropic_models, dns_resolve)
land alongside their corresponding SaaS providers in later phases.
"""
from __future__ import annotations

from typing import Protocol

from secret_rotator.schema import Verify


class VerifierProtocol(Protocol):
    def check(self, verify: Verify, new_value: str | None = None) -> tuple[str, str | None]:
        """Return (status, error_msg). status ∈ {"ok", "fail", "skipped"}."""
        ...


def get_verifier(kind: str | None) -> "VerifierProtocol":
    if kind is None or kind == "noop":
        from secret_rotator.verifiers.noop import NoopVerifier

        return NoopVerifier()
    if kind == "http_200":
        from secret_rotator.verifiers.http import Http200Verifier

        return Http200Verifier()
    if kind == "http_get":
        from secret_rotator.verifiers.http_get import HttpGetVerifier

        return HttpGetVerifier()
    if kind == "cf-token-verify":
        from secret_rotator.verifiers.cf import CloudflareTokenVerifier

        return CloudflareTokenVerifier()
    if kind == "gitlab-var-present":
        from secret_rotator.verifiers.gitlab import GitlabVarPresentVerifier

        return GitlabVarPresentVerifier()
    if kind == "gitlab-var-drift":
        from secret_rotator.verifiers.gitlab_ci_var_drift import GitlabCiVarDriftVerifier

        return GitlabCiVarDriftVerifier()
    if kind == "render-env-present":
        from secret_rotator.verifiers.render import RenderEnvPresentVerifier

        return RenderEnvPresentVerifier()
    if kind == "tg_get_me":
        from secret_rotator.verifiers.tg_get_me import TgGetMeVerifier

        return TgGetMeVerifier()
    if kind == "gitlab-pat-verify":
        from secret_rotator.verifiers.gitlab_pat import GitlabPatVerifier

        return GitlabPatVerifier()
    if kind == "gitlab-runner-verify":
        from secret_rotator.verifiers.gitlab_pat import GitlabRunnerVerifier

        return GitlabRunnerVerifier()
    if kind == "omada_login":
        from secret_rotator.verifiers.omada_login import OmadaLoginVerifier

        return OmadaLoginVerifier()
    raise NotImplementedError(
        f"Verifier kind '{kind}' not implemented yet."
    )
