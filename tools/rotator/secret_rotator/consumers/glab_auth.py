"""glab_auth consumer — re-sync the glab CLI config from a rotated PAT.

`gitlab-pat-d8vee` has a hidden consumer: the glab CLI config
(`~/Library/Application Support/glab-cli/config.yml`, `hosts.<host>.token`).
After rotation glab keeps the stale token until manually re-set, so
`glab auth status` fails and every glab/git call 401s
(memory: feedback_glab_cli_hidden_consumer; lesson 166).

This consumer runs the proven manual fix automatically:

    printf '%s' <token> | glab auth login --hostname <host> --stdin

The token is piped on stdin — never in argv (so it isn't visible in
`ps`, shell history, or SSH-agent logs), matching the ssh_env pattern.

Self-verify (no separate Verify needed): after login, run
`glab auth status` and parse the **per-host block**. Lesson 166: the
`glab auth status` exit code is ERROR whenever the default host
`gitlab.com` is unauthed — even when the target host is fully authed —
so the exit code is unreliable. We assert the text
`Logged in to <host>` appears (in stdout OR stderr; glab version-
dependent), and, if `consumer.expected_user` is set, that the block
reads `Logged in to <host> as <expected_user>` (identity binding).

Schema fields used:
  consumer.host           → glab hostname (e.g. gitlab.pandaops.dev)
  consumer.expected_user  → optional; assert glab auths as this username
"""
from __future__ import annotations

import logging
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.glab_auth")


class GlabAuthConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> tuple[str, str]:
        host = consumer.host
        if not host:
            raise ValueError("glab_auth consumer requires host")
        if not new_value:
            raise ValueError("glab_auth consumer refuses empty value")

        target_label = f"glab_auth:{host}"
        if dry_run:
            return "skipped", target_label

        login = subprocess.run(
            ["glab", "auth", "login", "--hostname", host, "--stdin"],
            input=new_value,
            text=True,
            capture_output=True,
            check=False,
        )
        if login.returncode != 0:
            raise RuntimeError(
                f"glab auth login failed (rc={login.returncode}) for {host}: "
                f"{login.stderr.strip()[:200]}"
            )

        # Self-verify via the per-host block — NOT the exit code (lesson 166).
        status = subprocess.run(
            ["glab", "auth", "status"],
            capture_output=True,
            text=True,
            check=False,
        )
        out = (status.stdout or "") + (status.stderr or "")
        if f"Logged in to {host}" not in out:
            raise RuntimeError(
                f"glab auth status does not confirm login to {host} "
                f"(read the per-host block, not the exit code): "
                f"{out.strip()[:200]}"
            )
        expected = consumer.expected_user
        if expected and f"Logged in to {host} as {expected}" not in out:
            raise RuntimeError(
                f"glab auth status identity mismatch for {host}: "
                f"expected user {expected!r} not found in host block"
            )

        log.info("glab_auth %s ok", host)
        return "ok", target_label
