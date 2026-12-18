"""PAN-759 — post-rotate credential-doc commit flow: new-branch + MR.

Spec authority: docs/superpowers/plans/2026-05-09-phonebook-credential-index.md
§A1 row 1 (L229) + §6 chain row 3 (L393); reconcile:
docs/superpowers/specs/2026-05-19-pan759-premise-reconcile.md

After a successful rotation the engine has written non-secret credential-doc
deltas to the working tree (`secrets-manifest.yaml` last_rotated/last_verified
stamp; `docs/security/rotation-events.md` append). Previously these were left
uncommitted for some uncontrolled path to sweep — the "rotator force-push to
main" blast surface (plan §A1 row 1, highest blast radius).

This module commits those deltas onto a fresh `rotator/*` feature branch and
opens an MR. **Hard invariants (acceptance #1):**

  - NEVER `git push --force` / `-f` / `--force-with-lease`
  - NEVER push, commit on, or reset `main`
  - only ever `git add` the explicit credential-doc paths (never `-A` / `.`)

**Post-success, best-effort (acceptance #4 spirit):** the rotation already
completed when this runs. A git/push/MR failure here must NEVER raise back
into the rotation — re-running a "stuck" rotation would re-rotate an
already-rotated secret. Failures are logged loudly; the operator recovers the
branch by hand. MR-open is softer still (push-to-branch is the load-bearing
safety win; MR is workflow convenience).

Disable entirely with `ROTATOR_NO_AUTOCOMMIT=1` (mirrors the codebase
`ROTATOR_NO_VW` / `ROTATOR_SKIP_PI5_SYNC` escape-hatch idiom).
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import time
import uuid
from datetime import date
from pathlib import Path
from typing import Iterable

log = logging.getLogger("secret_rotator.gitflow")

_REMOTE = "origin"
_TARGET = "main"


class _ForcePushGuard(RuntimeError):
    """Raised internally if a constructed argv would ever force-push or touch
    main. Caught locally — defense-in-depth against a future edit, never
    surfaces to the rotation."""


def _run(repo_root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    argv = ["git", "-C", str(repo_root), *args]
    # Defense-in-depth: no git argv this module emits may ever force-push.
    if any(a in ("--force", "-f", "--force-with-lease") for a in args):
        raise _ForcePushGuard(f"refusing force-push argv: {args}")
    log.debug("gitflow git %s", " ".join(args))
    return subprocess.run(argv, capture_output=True, text=True, check=check)


def _push_backoff_seconds() -> list[float]:
    """Retry-backoff schedule for the credential-doc push: default 3 retries
    (4 attempts total) at 2/4/8s. Override via ROTATOR_PUSH_RETRY_BACKOFF
    (comma-separated seconds, e.g. "0,0,0" in tests)."""
    raw = os.environ.get("ROTATOR_PUSH_RETRY_BACKOFF")
    if raw:
        try:
            return [float(x) for x in raw.split(",") if x.strip() != ""]
        except ValueError:
            log.warning("gitflow: bad ROTATOR_PUSH_RETRY_BACKOFF=%r — using default", raw)
    return [2.0, 4.0, 8.0]


def _branch_name(secret_name: str) -> str:
    safe = "".join(c if (c.isalnum() or c in "-_") else "-" for c in secret_name)
    # `auto/` prefix is in the repo branch-policy allowlist (feat/fix/chore/
    # docs/refactor/test/ci/sec/auto); the old `rotator/` prefix was NOT, so
    # the branch-anchor pre-commit hook rejected every credential-doc commit
    # ("does not match safe pattern") and the commit was silently lost. Keep
    # the rotator-identifiable token as a path segment after auto/. (2026-05-29)
    return f"auto/rotator-{safe}-{date.today().isoformat()}-{uuid.uuid4().hex[:6]}"


def _safe_secret_name(secret_name: str) -> str:
    """Same sanitization _branch_name uses — share for re-entrancy match."""
    return "".join(c if (c.isalnum() or c in "-_") else "-" for c in secret_name)


def _find_open_rotator_mr(repo_root: Path, secret_name: str) -> str | None:
    """PAN-766: list open MRs whose source branch matches the rotator pattern
    for THIS secret. Returns the matching source-branch name (first hit) or
    None. Used to short-circuit a duplicate MR open when a prior rotator
    branch for the same secret is still pending review.
    """
    if shutil.which("glab") is None:
        return None
    safe = _safe_secret_name(secret_name)
    needle = f"auto/rotator-{safe}-"
    try:
        r = subprocess.run(
            ["glab", "mr", "list", "--per-page", "100"],
            cwd=str(repo_root), capture_output=True, text=True, check=False, timeout=15,
        )
    except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    for line in (r.stdout or "").splitlines():
        # glab CLI output wraps the source-branch in `(...)` — strip parens
        # before the startswith check.
        if needle in line:
            for tok in line.replace("\t", " ").split():
                cleaned = tok.strip("()")
                if cleaned.startswith("auto/rotator-") and safe in cleaned:
                    return cleaned
            return needle.rstrip("-")
    return None


def _open_mr(repo_root: Path, branch: str, secret_name: str) -> None:
    """Best-effort MR open via glab. Absent/failing glab is non-fatal.

    PAN-766: skip MR-open if a prior open rotator MR for the same secret
    already exists — duplicates would conflict on the same manifest region
    and waste reviewer cycles.
    """
    if shutil.which("glab") is None:
        log.warning("gitflow: glab not on PATH — branch %s pushed, open MR manually", branch)
        return
    existing = _find_open_rotator_mr(repo_root, secret_name)
    if existing and existing != branch:
        log.warning(
            "gitflow: open rotator MR for %r already exists on branch %s — "
            "skipping duplicate MR open for %s (rebase/merge prior MR first)",
            secret_name, existing, branch,
        )
        return
    title = f"rotator: {secret_name} credential-doc update"
    body = (
        f"Automated post-rotation credential-doc commit for `{secret_name}` "
        f"(PAN-759). Manifest `last_rotated`/`last_verified` stamp + "
        f"`rotation-events.md` append. No secret values committed."
    )
    try:
        r = subprocess.run(
            [
                "glab", "mr", "create",
                "--source-branch", branch,
                "--target-branch", _TARGET,
                "--title", title,
                "--description", body,
                "--yes", "--remove-source-branch",
            ],
            cwd=str(repo_root), capture_output=True, text=True, check=False,
        )
        if r.returncode != 0:
            log.warning("gitflow: glab mr create rc=%s — open MR manually for %s",
                        r.returncode, branch)
    except (OSError, subprocess.SubprocessError) as e:
        log.warning("gitflow: glab mr create errored (%s) — open MR manually for %s",
                    e.__class__.__name__, branch)


def commit_credential_docs(
    repo_root: Path,
    paths: Iterable[Path],
    secret_name: str,
    *,
    dry_run: bool = False,
) -> str | None:
    """Commit credential-doc deltas onto a fresh rotator/* branch + open MR.

    Returns the branch name on a successful push, else None. NEVER raises into
    the caller — the rotation already succeeded by the time this runs.
    """
    if dry_run or os.environ.get("ROTATOR_NO_AUTOCOMMIT") == "1":
        log.info("gitflow: skipped (dry_run=%s, NO_AUTOCOMMIT=%s)",
                 dry_run, os.environ.get("ROTATOR_NO_AUTOCOMMIT"))
        return None

    repo_root = Path(repo_root)
    rels: list[str] = []
    for p in paths:
        p = Path(p)
        if not p.exists():
            continue
        try:
            rels.append(str(p.relative_to(repo_root)))
        except ValueError:
            log.warning("gitflow: %s outside repo_root %s — skipped", p, repo_root)

    if not rels:
        log.warning("gitflow: no credential-doc paths to commit")
        return None

    branch = _branch_name(secret_name)
    if branch == _TARGET or not branch.startswith("auto/rotator-"):
        log.error("gitflow: refusing unsafe branch name %r", branch)
        return None

    orig_ref: str | None = None
    moved = False
    committed = False
    try:
        # Only proceed if the targeted docs actually changed.
        st = _run(repo_root, "status", "--porcelain", "--", *rels, check=False)
        if not st.stdout.strip():
            log.info("gitflow: no changes in %s — nothing to commit", rels)
            return None

        orig = _run(repo_root, "rev-parse", "--abbrev-ref", "HEAD", check=False)
        orig_ref = orig.stdout.strip() or None

        # Fresh branch off current HEAD; uncommitted doc deltas carry over.
        _run(repo_root, "checkout", "-b", branch)
        moved = True

        _run(repo_root, "add", "--", *rels)  # explicit paths only — never -A
        staged = _run(repo_root, "diff", "--cached", "--quiet", check=False)
        if staged.returncode == 0:
            log.info("gitflow: nothing staged after add — aborting clean")
            return None

        # No [skip ci] trailer: infra-manager sets
        # only_allow_merge_if_pipeline_succeeds=true and does not accept
        # skipped pipelines, so a skipped-pipeline branch is unmergeable and
        # strands the credential-doc MR on the rebase treadmill (2026-12-04).
        msg = (
            f"chore(rotator): {secret_name} credential-doc update\n\n"
            f"Post-rotation last_rotated/last_verified stamp + rotation-events "
            f"append. No secret values. PAN-759.\n"
        )
        # PAN-766: opt-in signed commits. ROTATOR_SIGN_COMMITS=1 requires the
        # operator has configured user.signingkey + gpg.format and that the
        # signing backend is reachable from the launchd context. We do NOT
        # enable signing by default — the rotation already succeeded by the
        # time we get here, and an unconfigured signing backend would lose
        # the auditable commit (the rotation succeeded but the credential-doc
        # delta would never reach origin).
        commit_args = ["commit", "-m", msg]
        if os.environ.get("ROTATOR_SIGN_COMMITS") == "1":
            commit_args.insert(1, "-S")
        _run(repo_root, *commit_args)
        committed = True

        # Hard invariant: feature branch only, no force. Retry transient push
        # failures with backoff — self-hosted GitLab behind tunnels/proxies can hit a
        # connector recreate (or any brief tunnel blip) makes the push 530 and
        # strand the credential-doc commit on a local-only branch. A single
        # attempt was leaving orphan auto/rotator-* branches to pile up
        # (2026-06-24). Backoff seconds are overridable for tests via
        # ROTATOR_PUSH_RETRY_BACKOFF (comma-separated).
        backoff = _push_backoff_seconds()
        push = _run(repo_root, "push", "-u", _REMOTE, branch, check=False)
        for attempt, delay in enumerate(backoff, start=1):
            if push.returncode == 0:
                break
            log.warning("gitflow: push attempt %d/%d of %s failed rc=%s — retrying in %ss",
                        attempt, len(backoff) + 1, branch, push.returncode, delay)
            time.sleep(delay)
            push = _run(repo_root, "push", "-u", _REMOTE, branch, check=False)
        if push.returncode != 0:
            log.error("gitflow: push of %s failed after %d attempts rc=%s — branch is "
                      "local-only, recover by hand. stderr=%s",
                      branch, len(backoff) + 1, push.returncode,
                      (push.stderr or "").splitlines()[-1:] )
            return None

        log.info("gitflow: pushed %s", branch)
        _open_mr(repo_root, branch, secret_name)
        return branch

    except _ForcePushGuard:
        log.exception("gitflow: force-push guard tripped — aborting commit flow")
        return None
    except subprocess.CalledProcessError as e:
        # PAN-837: surface subprocess context so operator can diagnose without re-running.
        stderr_tail = (e.stderr or "").strip().splitlines()[-3:] if e.stderr else []
        log.error(
            "gitflow: commit flow failed (CalledProcessError rc=%s cmd=%s stderr=%s) — "
            "rotation already succeeded; recover credential-doc commit by hand",
            e.returncode, e.cmd, " | ".join(stderr_tail)[:200],
        )
        return None
    except (OSError, subprocess.SubprocessError) as e:
        log.error("gitflow: commit flow failed (%s) — rotation already succeeded; "
                  "recover credential-doc commit by hand", e.__class__.__name__)
        return None
    finally:
        # Return the work-repo to its original ref so the NEXT rotation branches
        # off main, not a stacked rotator/* branch. Safe only once the deltas
        # are committed on the rotator branch (clean tree). On a pre-commit
        # abort the tree may still be dirty — a non-forced checkout will then
        # fail and we deliberately leave the operator on the rotator branch
        # with their (uncommitted) deltas rather than discard them with -f.
        if moved and orig_ref:
            chk = _run(repo_root, "checkout", orig_ref, check=False)
            if chk.returncode != 0:
                log.warning("gitflow: could not restore %s (tree may be dirty) — "
                            "left on %s", orig_ref, branch)
            elif committed:
                # Re-materialize the stamped credential-docs into the restored
                # working tree as an UNCOMMITTED delta. This is exactly the
                # pre-PAN-759 status quo (the rotator always left an
                # uncommitted manifest stamp), so a subsequent `rotate-due`
                # run reads the fresh last_rotated and does NOT re-rotate an
                # already-rotated secret (advisor re-entrancy concern #2).
                # The auditable commit + MR still live on `branch`; main's
                # committed history is untouched. Never force, never main.
                rm = _run(repo_root, "checkout", branch, "--", *rels, check=False)
                if rm.returncode != 0:
                    log.warning("gitflow: could not re-materialize stamp from "
                                "%s — next run may re-rotate; recover by hand",
                                branch)
