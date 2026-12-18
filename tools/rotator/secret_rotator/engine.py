"""Rotation state machine driver.

State flow (design §6):
  pending → created → distributed → verified → revoked → done
                │           │            │          │
                └─ on fail ─┴────────────┴──────────┘
                                    ▼
                                  stuck

Concurrency: per-secret flock acquired by caller (cli.py via secret_lock()).
Idempotency: state file persisted at every step; resume() picks up from
last committed step.

Secret-handling invariants:
- new_value is held in memory only, never written to disk except via consumer
- state file records key_id + status, NEVER the value
- Persisted errors/targets are scrubbed centrally by save_state(), using
  leakguard plus exact in-memory values; unavailable redaction refuses writes
"""
from __future__ import annotations

import logging
from datetime import date
from pathlib import Path

import yaml

from secret_rotator.consumers import get_consumer
from secret_rotator.consumers.file import FileConsumer
from secret_rotator.consumers.sops_consumer import SopsConsumer
from secret_rotator.gitflow import commit_credential_docs
from secret_rotator.providers import get_provider
from secret_rotator.schema import Manifest, Secret
from secret_rotator.state import (
    ConsumerResult,
    State,
    VerifyResult,
    load_state,
    save_state,
    scrub_text,
    utc_now_iso,
)
from secret_rotator.verifiers import get_verifier

log = logging.getLogger("secret_rotator.engine")


def _regen_phonebook_safe(manifest_path: Path, repo_root: Path) -> None:
    """Module-level regen helper. Imported via monkeypatch for tests."""
    from secret_rotator.cli import cmd_audit_regen_phonebook
    cmd_audit_regen_phonebook(
        manifest=manifest_path,
        out=repo_root / "docs" / "security" / "PHONEBOOK.md",
    )


class EngineError(RuntimeError):
    pass


class RotationEngine:
    def __init__(
        self,
        manifest: Manifest,
        manifest_path: Path,
        state_dir: Path,
        dry_run: bool = False,
        no_git: bool = False,
    ) -> None:
        self.manifest = manifest
        self.manifest_path = manifest_path
        self.repo_root = manifest_path.parent
        self.state_dir = state_dir
        self.dry_run = dry_run
        self.no_git = no_git

    def rotate(self, name: str, resume: bool = False, if_due: bool = False) -> State:
        secret = self.manifest.by_name(name)
        if secret is None:
            raise EngineError(f"secret '{name}' not in manifest")

        if if_due and secret.status() not in ("overdue", "never"):
            log.info("secret '%s' status=%s (not due) — skipping (--if-due)", name, secret.status())
            existing = load_state(self.state_dir, name)
            return existing or State(secret_name=name, step="done", started_at=utc_now_iso())

        # Every secret MUST carry a rotation_log consumer with log_file populated
        # so partial / failed runs still leave an audit trail. Silent skip is what
        # let pandaops-infrabot-token rotate 4× in two weeks with zero entries in
        # docs/security/rotation-events.md. Fail-loud per feedback_existence_guard_fail_closed.
        log_consumers = [
            c for c in secret.consumers
            if c.kind == "rotation_log" and c.log_file
        ]
        if not log_consumers:
            raise EngineError(
                f"secret '{name}' is missing a rotation_log consumer with log_file set — "
                "add one to secrets-manifest.yaml (every rotation needs an audit trail)."
            )

        if self.dry_run:
            return self._dry_run_plan(secret, State(secret_name=name, step="pending", started_at=utc_now_iso()))

        state = load_state(self.state_dir, name)
        if state is None:
            state = State(secret_name=name, step="pending", started_at=utc_now_iso())
            save_state(self.state_dir, state)
        elif state.step in ("done", "aborted"):
            log.info("rotation already %s — starting new one", state.step)
            # PAN-1100: carry forward previous run's new_key_id as this run's
            # old_key_id so revoke_old has a target. Without this, re-rotating
            # a previously-rotated entry leaves the prior credential alive at
            # the provider — silent half-rotation. Identity_probe fallback in
            # _step_create only fires when old_key_id IS None, so this
            # supersedes it (which is correct: we *know* the prior id).
            prev_new_key_id = state.new_key_id
            state = State(
                secret_name=name,
                step="pending",
                started_at=utc_now_iso(),
                old_key_id=prev_new_key_id,
            )
            save_state(self.state_dir, state)
        elif not resume:
            raise EngineError(
                f"in-flight rotation for '{name}' (step={state.step}). "
                f"Pass --resume to continue or run `secret-rotate abort {name}` first."
            )

        if resume and state.step == "created":
            print(
                f"[resume] '{secret.name}': distribution failed after key was minted. "
                "Re-paste the SAME key you already created at the provider — do NOT mint a new one."
            )
        try:
            new_value = self._resume_or_create(secret, state, resume=resume)
            try:
                self._step_distribute(secret, state, new_value)
            except Exception:
                self._rollback_undistributed_mint(secret, state)
                raise
            self._step_verify(secret, state, new_value)
            self._step_revoke(secret, state)
            self._step_done(secret, state)
        except Exception as e:
            state.error = str(e)
            state.touch("stuck")
            save_state(self.state_dir, state)
            raise

        # PAN-762 Slice C.2 — finalize: update_manifest → regen_phonebook → commit_credential_docs.
        # PAN-759: commit the non-secret credential-doc deltas onto a fresh
        # rotator/* branch + MR — never force, never main. Post-success and
        # best-effort: the rotation is already done; a git failure here must
        # NOT raise (would re-rotate an already-rotated secret on resume).
        self._finalize_post_step_done(secret)

        return state

    def _resume_or_create(self, secret: Secret, state: State, *, resume: bool) -> str:
        """Recover a durable one-time value on resume instead of minting again.

        Providers such as OCI return a token value exactly once. Once the first
        durable consumer (normally Vaultwarden) succeeds, a later consumer or
        verifier failure must resume from that copy. If a process stopped after
        mint but before any durable consumer succeeded, revoke the orphaned mint
        before allowing one replacement mint.
        """
        provider = get_provider(secret.provider.kind)
        if not resume or not state.new_key_id or not hasattr(provider, "recover_new_value"):
            return self._step_create(secret, state)

        durable_success = any(
            r.kind != "rotation_log" and r.status == "ok"
            for r in state.consumer_results
        )
        if durable_success:
            value = provider.recover_new_value(secret.provider, state.new_key_id)
            state.protect_values([value])
            state.touch("created")
            state.error = None
            save_state(self.state_dir, state)
            log.info(
                "[%s] resumed existing key_id=%s from durable consumer; no mint",
                secret.name,
                state.new_key_id,
            )
            return value

        if hasattr(provider, "rollback_new"):
            orphan_id = state.new_key_id
            provider.rollback_new(secret.provider, orphan_id)
            state.new_key_id = None
            state.error = None
            state.consumer_results = []
            state.verify_results = []
            state.touch("pending")
            save_state(self.state_dir, state)
            log.info(
                "[%s] revoked undelivered key_id=%s before replacement mint",
                secret.name,
                orphan_id,
            )
        return self._step_create(secret, state)

    def _rollback_undistributed_mint(self, secret: Secret, state: State) -> None:
        """Revoke a new provider token when zero non-log consumers succeeded.

        Once any real consumer has the new value, the safe path is resume: old
        and new stay active and the durable first consumer supplies the one-time
        value. With zero successful consumers, the new token is an orphan and
        can be revoked immediately without breaking a destination.
        """
        if not state.new_key_id:
            return
        if any(
            r.kind != "rotation_log" and r.status == "ok"
            for r in state.consumer_results
        ):
            return
        provider = get_provider(secret.provider.kind)
        if not hasattr(provider, "rollback_new"):
            return
        provider.rollback_new(secret.provider, state.new_key_id)
        state.new_key_id = None
        state.touch("pending")
        save_state(self.state_dir, state)

    def _finalize_post_step_done(self, secret: "Secret") -> None:
        """Sequence: update_manifest → stamp_ledger → regen_phonebook → commit_credential_docs.

        regen failure does NOT downgrade rotation state — log + proceed to commit
        (commit list omits PHONEBOOK.md on regen fail; helper startup mtime guard
        + CI drift-check catch the stale file at next interaction)."""
        self._update_manifest(secret)
        self._stamp_generation_ledger(secret)
        try:
            _regen_phonebook_safe(self.manifest_path, self.repo_root)
        except Exception as e:  # noqa: BLE001
            # The helper reads manifests/docs, so its exception text is unlikely
            # to carry credential material — but it is unreviewed output heading
            # for a persisted audit log, so it gets the same fail-closed
            # redaction gate as state evidence (B1).
            safe_detail = scrub_text(str(e))
            log.error(
                "regen_failed: %s — rotation stays done, helper startup guard will surface stale PHONEBOOK.md",
                f"{e.__class__.__name__}: {safe_detail}".rstrip(": "),
            )
            for c in secret.consumers:
                if c.kind == "rotation_log" and c.log_file:
                    try:
                        with Path(c.log_file).open("a") as f:
                            f.write(f"- regen_failed: {secret.name}: {e.__class__.__name__}: {safe_detail}\n")
                    except Exception:
                        pass
        self._commit_credential_docs(secret)

    def _dry_run_plan(self, secret: Secret, state: State) -> State:
        """Emit a non-destructive plan: list provider+consumers+verifiers.

        No provider call, no consumer writes, no API mutations. Mirrors what
        a real rotation WOULD do, in order. Engine and provider plugins are
        importable / registered (validates kinds), but no side effects fire.
        """
        log.info("[DRY-RUN] secret=%s", secret.name)
        log.info("[DRY-RUN]  provider: kind=%s key_name=%s admin_ref=%s",
                 secret.provider.kind,
                 secret.provider.key_name or "(unset)",
                 secret.provider.admin_key_ref or "(unset)")
        # Validate plugin registration without invoking side effects.
        get_provider(secret.provider.kind)
        for c in secret.consumers:
            get_consumer(c.kind)  # validates registration
            label = (
                c.keychain_service or c.vw_item_name or c.host
                or c.env_path or c.log_file or c.service_id or "(no-target)"
            )
            log.info("[DRY-RUN]  consumer: kind=%s target=%s", c.kind, label)
            if c.verify:
                get_verifier(c.verify.kind)  # validates registration
                log.info("[DRY-RUN]  verify:   kind=%s url=%s",
                         c.verify.kind, c.verify.url or "(default)")
        log.info("[DRY-RUN] no API calls made; no state file mutated")
        return state

    def abort(self, name: str) -> tuple[str, State]:
        state = load_state(self.state_dir, name)
        if state is None:
            raise EngineError(f"no state file for '{name}' — nothing to abort")
        prev_step = state.step
        state.touch("aborted")
        save_state(self.state_dir, state)
        return prev_step, state

    def _step_create(self, secret: Secret, state: State) -> str:
        provider = get_provider(secret.provider.kind)
        # Pre-flight: capture old_key_id by reading current value from any
        # consumer that supports read_current() and probing it via the
        # provider's identity_probe(). Without this, _step_revoke is a no-op
        # and old PATs/tokens accumulate forever.
        # A prior manual capture has a non-provider label (manual-...), not an
        # upstream token ID. Probe the current consumer before an API rotation
        # so account-token revoke targets the real Cloudflare token ID.
        # Vault-prestaged providers (probe_vault_is_new_value, e.g.
        # saas-anthropic-managed) REQUIRE the operator to pre-stage the NEW
        # value into the vault BEFORE rotate — the documented capture step.
        # read_current() on the vault consumer therefore returns the NEW
        # value, and probing it would bind old_key_id to the key this run is
        # about to adopt, so revoke_old would disable the live new key
        # (2026-12-14 anthropic-api-key incident). Never probe those; the
        # post-mint guard below resolves the true old id instead.
        needs_probe = not getattr(provider, "probe_vault_is_new_value", False) and (
            state.old_key_id is None or state.old_key_id.startswith("manual-")
        )
        if needs_probe and hasattr(provider, "identity_probe"):
            for c in secret.consumers:
                try:
                    consumer = get_consumer(c.kind)
                except NotImplementedError:
                    continue
                if not hasattr(consumer, "read_current"):
                    continue
                try:
                    current = consumer.read_current(c, repo_root=self.repo_root)
                except TypeError:
                    current = consumer.read_current(c)
                if not current:
                    continue
                state.protect_values([current])
                old = provider.identity_probe(secret.provider, current)
                if old:
                    state.old_key_id = old
                    log.info("[%s] captured old key_id=%s from %s", secret.name, old, c.kind)
                    save_state(self.state_dir, state)
                    break
        # Providers that need filesystem context (e.g. cloudflare → policy
        # template path) accept repo_root; pass when supported. A mint failure
        # may embed the minted value before protect_values() ran, so the
        # re-raised EngineError carries scrubbed evidence only (B4 hardening).
        try:
            new_value, new_key_id = provider.create_new_value(
                secret.provider, repo_root=self.repo_root
            )
        except TypeError:
            new_value, new_key_id = provider.create_new_value(secret.provider)
        except Exception as e:
            # A mint failure can occur before protect_values() and may embed an
            # arbitrary (un-shaped) secret in its message, which shape redaction
            # cannot catch. Fail closed: surface the exception class only.
            raise EngineError(f"provider mint failed: {e.__class__.__name__}") from None
        state.protect_values([new_value])
        # Post-mint guard for vault-prestaged providers (probe_vault_is_new_value)
        # and universal collision guard:
        # - For prestaged providers the vault value is the NEW value by the time
        #   rotate runs, so a missing old_key_id (lost/first state) can only be
        #   resolved from the provider's own active-key list — never by probing
        #   the vault. Ask the provider for the true old id.
        # - old_key_id equal to the adopted key's id is always wrong — that id
        #   IS the new key (2026-12-14 anthropic-api-key incident: revoke_old
        #   then disabled the live new key and every consumer 401'd). Resolve
        #   the true old id, or drop the target so revoke_old stays a no-op —
        #   an un-revoked old key accumulates, which is recoverable, unlike a
        #   disabled live key.
        guard_needed = (state.old_key_id == new_key_id) or (
            getattr(provider, "probe_vault_is_new_value", False) and not state.old_key_id
        )
        if guard_needed:
            resolver = getattr(provider, "resolve_old_key_id", None)
            resolved = None
            if callable(resolver):
                try:
                    resolved = resolver(secret.provider, new_key_id)
                except Exception as e:  # noqa: BLE001 — fail safe, not fail open
                    log.warning(
                        "[%s] resolve_old_key_id failed: %s",
                        secret.name,
                        e.__class__.__name__,
                    )
            if resolved and resolved != new_key_id:
                if state.old_key_id == new_key_id:
                    log.warning(
                        "[%s] old_key_id collided with new key id — resolved true old key %s",
                        secret.name,
                        resolved,
                    )
                state.old_key_id = resolved
            else:
                if state.old_key_id == new_key_id:
                    log.warning(
                        "[%s] old_key_id collided with new key id — cleared revoke target "
                        "(previous key left active; revoke it manually)",
                        secret.name,
                    )
                state.old_key_id = None
            save_state(self.state_dir, state)
        state.new_key_id = new_key_id
        state.touch("created")
        save_state(self.state_dir, state)
        log.info("[%s] created new value (key_id=%s)", secret.name, new_key_id)
        return new_value

    def _step_distribute(self, secret: Secret, state: State, new_value: str) -> None:
        # rotation_log MUST always run, even when a prior consumer raises — otherwise
        # partial / failed rotations leave no audit trail (the infrabot 4×/2wk gap).
        # Split it out, run all other consumers first (early-exit on raise), then
        # always run rotation_log in finally before re-raising.
        other_consumers = [c for c in secret.consumers if c.kind != "rotation_log"]
        log_consumers = [c for c in secret.consumers if c.kind == "rotation_log"]
        results: list[ConsumerResult] = []
        distribute_exc: Exception | None = None

        try:
            for c in other_consumers:
                consumer = get_consumer(c.kind)
                try:
                    if isinstance(consumer, (SopsConsumer, FileConsumer)):
                        status, target = consumer.apply(c, new_value, dry_run=self.dry_run, repo_root=self.repo_root)
                    else:
                        status, target = consumer.apply(c, new_value, dry_run=self.dry_run)
                    if status == "fail":
                        results.append(ConsumerResult(
                            kind=c.kind,
                            target="",
                            status="fail",
                            error=target,
                        ))
                        distribute_exc = EngineError(
                            f"{c.kind} consumer reported failure: {target}"
                        )
                        break
                    results.append(ConsumerResult(kind=c.kind, target=target, status=status))
                except Exception as e:
                    results.append(ConsumerResult(kind=c.kind, target="", status="fail", error=str(e)))
                    distribute_exc = e
                    break
        finally:
            for c in log_consumers:
                consumer = get_consumer(c.kind)
                # PAN-490: rotation_log consumer reads context from env (json).
                ctx_token = self._set_log_context(secret, state, results)
                try:
                    status, target = consumer.apply(c, new_value, dry_run=self.dry_run)
                    results.append(ConsumerResult(kind=c.kind, target=target, status=status))
                except Exception as e:
                    # rotation_log itself failed — record but never mask the underlying
                    # distribute failure if there is one. Log to engine logger so it surfaces.
                    log.error("rotation_log consumer raised: %s", e)
                    results.append(ConsumerResult(kind=c.kind, target="", status="fail", error=str(e)))
                finally:
                    if ctx_token is not None:
                        self._clear_log_context(ctx_token)
            state.consumer_results = results
            save_state(self.state_dir, state)

        if distribute_exc is not None:
            raise distribute_exc

        state.touch("distributed")
        save_state(self.state_dir, state)

    def _set_log_context(self, secret: Secret, state: State, results_so_far: list[ConsumerResult]) -> str | None:
        """Set ROTATOR_LOG_CONTEXT env JSON for rotation_log consumer (PAN-490).

        Returns the prior value (None if unset) so caller can restore it.
        Counts cover the NON-LOG consumers only — rotation_log itself is the
        consumer rendering the block, so attempted/ok/failed describe the
        distribute outcomes the block records, and ok+failed sums to attempted.
        """
        import getpass
        import json as _json
        import os as _os
        import socket as _socket
        ok = sum(1 for r in results_so_far if r.status == "ok")
        failed = sum(1 for r in results_so_far if r.status == "fail")
        attempted = len(results_so_far)
        # Best-effort verifier summary — verify happens after distribute, so at
        # this point we don't know verifier status. Block will reflect this as
        # the verifier kind alone (status omitted).
        verify_kind = None
        for c in secret.consumers:
            if c.verify and c.verify.kind != "noop":
                verify_kind = c.verify.kind
                break
        ctx = {
            "secret_name": secret.name,
            "provider_kind": secret.provider.kind,
            "key_id": state.new_key_id,
            "consumers_attempted": attempted,
            "consumers_ok": ok,
            "consumers_failed": failed,
            "verifier_kind": verify_kind,
            "verifier_status": None,  # populated post-verify; rotation_log runs in distribute step
            "actor": f"{getpass.getuser()}@{_socket.gethostname()}",
        }
        prior = _os.environ.get("ROTATOR_LOG_CONTEXT")
        _os.environ["ROTATOR_LOG_CONTEXT"] = _json.dumps(ctx)
        # PAN-499: export repo root so the rotation_log consumer resolves a
        # relative log_file against the manifest dir, not the process cwd.
        # Owned by the engine; cleared in _clear_log_context.
        _os.environ["ROTATOR_REPO_ROOT"] = str(self.repo_root)
        return prior if prior is not None else "__UNSET__"

    @staticmethod
    def _clear_log_context(prior: str | None) -> None:
        import os as _os
        if prior == "__UNSET__":
            _os.environ.pop("ROTATOR_LOG_CONTEXT", None)
        elif prior is not None:
            _os.environ["ROTATOR_LOG_CONTEXT"] = prior
        # PAN-499: ROTATOR_REPO_ROOT is engine-owned; always drop on clear.
        _os.environ.pop("ROTATOR_REPO_ROOT", None)

    def _step_verify(self, secret: Secret, state: State, new_value: str) -> None:
        results: list[VerifyResult] = []
        for c in secret.consumers:
            verifier = get_verifier(c.verify.kind if c.verify else None)
            verify_cfg = c.verify
            if verify_cfg is not None and verify_cfg.token_ref is None and c.token_ref is not None:
                verify_cfg = verify_cfg.model_copy(update={"token_ref": c.token_ref})
            try:
                status, err = verifier.check(verify_cfg, new_value=new_value)
                results.append(VerifyResult(
                    kind=c.verify.kind if c.verify else "noop",
                    status=status,
                    at=utc_now_iso(),
                    error=err,
                ))
                if status == "fail":
                    raise EngineError(f"verify failed for {c.kind}: {err}")
            except EngineError:
                state.verify_results = results
                raise
        state.verify_results = results
        state.touch("verified")
        save_state(self.state_dir, state)

    def _step_revoke(self, secret: Secret, state: State) -> None:
        provider = get_provider(secret.provider.kind)
        provider.revoke_old(secret.provider, state.old_key_id)
        state.touch("revoked")
        save_state(self.state_dir, state)

    def _step_done(self, secret: Secret, state: State) -> None:
        state.touch("done")
        save_state(self.state_dir, state)

    def _update_manifest(self, secret: Secret) -> None:
        """Stamp last_rotated + last_verified back into manifest YAML."""
        today = date.today().isoformat()
        raw = yaml.safe_load(self.manifest_path.read_text())
        for entry in raw.get("secrets", []):
            if entry.get("name") == secret.name:
                entry["last_rotated"] = today
                entry["last_verified"] = today
        self.manifest_path.write_text(
            yaml.safe_dump(raw, sort_keys=False, default_flow_style=False)
        )

    def _stamp_generation_ledger(self, secret: Secret) -> Path | None:
        """Record value-free generation metadata in .rotator/ledger/<name>.json."""
        if getattr(self, "dry_run", False):
            return None
        secret_name = getattr(secret, "name", None)
        if not isinstance(secret_name, str) or not secret_name:
            return None
        try:
            import os
            from secret_rotator.interconnects import GenerationRecord
            from secret_rotator.interconnects.sops import SopsInterconnect

            host_slug = (
                os.environ.get("PHONEBOOK_LOCAL_HOST")
                or os.uname().nodename.split(".")[0].lower()
            )
            store = SopsInterconnect(self.repo_root)
            cur = store.read_meta(secret_name)
            prev_gen = cur.generation if cur else 0
            next_gen = prev_gen + 1
            acks = dict(cur.host_acks) if cur else {}
            acks[host_slug] = next_gen
            rec = GenerationRecord(
                secret_name=secret_name,
                generation=next_gen,
                lease_owner=host_slug,
                rotated_at=utc_now_iso(),
                host_acks=acks,
            )
            store.cas_update(secret_name, prev_gen, rec)
            return store._record_path(secret_name)
        except Exception as e:  # noqa: BLE001 — metadata ledger must never fail a done rotation
            log.warning("generation ledger stamp skipped (%s)", e.__class__.__name__)
            return None

    def _commit_credential_docs(self, secret: Secret) -> None:
        """Collect the rotation's credential-doc paths and hand them to the
        new-branch+MR commit flow. NEVER raises — wraps gitflow defensively
        so a git fault cannot fail an already-completed rotation."""
        if self.no_git:
            return
        paths = [self.manifest_path]
        for c in secret.consumers:
            if c.kind == "rotation_log" and c.log_file:
                lf = Path(c.log_file)
                paths.append(lf if lf.is_absolute() else self.repo_root / lf)
            elif c.kind == "sops" and c.sops_path:
                sp = Path(c.sops_path)
                paths.append(sp if sp.is_absolute() else self.repo_root / sp)
        ledger_path = self.repo_root / ".rotator" / "ledger" / f"{secret.name.replace('/', '_')}.json"
        if ledger_path.exists():
            paths.append(ledger_path)
        # PAN-762 Slice C.2 — include regenerated PHONEBOOK.md when present.
        phonebook_path = self.repo_root / "docs" / "security" / "PHONEBOOK.md"
        if phonebook_path.exists():
            paths.append(phonebook_path)
        try:
            commit_credential_docs(
                self.repo_root, paths, secret.name, dry_run=self.dry_run
            )
        except Exception as e:  # noqa: BLE001 — post-success belt-and-braces
            log.error(
                "credential-doc commit flow raised unexpectedly (%s) — "
                "rotation already succeeded; recover the commit by hand",
                e.__class__.__name__,
            )
