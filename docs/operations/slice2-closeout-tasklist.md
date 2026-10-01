# Slice 2 closeout + slice 3 — ordered tasklist

Rule for this list: an item is not done because the code is written. It is done
when the claim is *verified*, and verification is named per item. A green suite
is not verification for items 1 and 2 — that is the whole point of item 1.

Repo roles (established, do not re-litigate):
- `pandadevops/phonebook` (id 21) — canonical SoT. `main` = `795adc8`.
- infra-manager — consumer. Still holds the live `secrets-manifest.yaml`.

---

## 1. Fix the fail-closed regression in `_load_redact`  [DONE — and I was wrong twice]

**CORRECTION 1 — it was not a code defect.** I reported this as "a real security
regression in the fail-closed path". That was wrong. `_load_redact` is correct in
both repos. The failure was **test-environment contamination**: `secret_rotator`
was installed editable from the *new* repo into the shared venv, so every test
run from infra-manager imported `/Users/d8vee/phonebook/tools/rotator/...`.
infra-manager's own rotator was fully shadowed — all 732 of its rotator tests
were silently exercising the other repo's code. The gate "failed" because it was
blocking `phonebook` in a test file while the *new* repo's `_load_redact`
imports `leakguard`.

**CORRECTION 2 — the remaining failure is pre-existing, not mine.**
`test_allowlist_anchoring.py::test_repo_anchor_resolves_to_this_checkout` fails
from any linked worktree because it asserts `REPO_ROOT/.git`, which in a
worktree is a *pointer file*, not the common dir. **This is already fixed on
`origin/main`** (`_git_common_dir()` helper, commit predating this work). The
worktree branch is simply on a stale base. Sync, do not "fix".

- 1a. SUPERSEDED — upstream already fixed this properly. Commit `2bcdd62`
      ("close openrouter verify hole, keyed-file perms, test shadowing") adds
      `tools/rotator/conftest.py`, which prepends the checkout's own
      `tools/rotator` to `sys.path` so it beats the editable-install
      meta_path finder. It is **version-controlled and travels with the branch**,
      which is strictly better than the `/tmp/im-venv` isolation I first
      reached for (that mutates machine state per branch and goes stale).
      `test_no_module_shadowing.py` guards it. Cherry-picked as `532f0a3`.
- 1b. DONE — no change needed to `_load_redact`. It was never wrong.
- 1c. DONE — the real mutation is covered upstream by
      `test_no_module_shadowing.py`, which fails if the shadowing recurs.

Also resolved along the way: `test_allowlist_anchoring.py` asserted
`REPO_ROOT/.git`, which in a linked worktree is a pointer *file*, not the common
dir. That is the identical bug `conftest.py` exists to prevent, already fixed in
the same upstream commit.

**Merge hazard hit, not resolved:** merging `origin/main` into this branch
conflicts in `docs/lessons-learned.md`, and both sides carry lessons the other
lacks (HEAD has 178–183; main has 175–177 and 184–194). The file also mixes
`## Lesson N` and `### N` conventions. **Do not side-pick it** — that silently
deletes six lessons. A real union merge is needed, and per this repo's own
Lessons 191 and 194 (both about exactly this class of loss) it must be verified
by content, not by count.

VERIFY: done.
- infra-manager rotator, isolated venv: **739 passed, 0 failed**
- infra-manager rotator, **shared venv with the new repo installed** (the real
  hazard): **739 passed, 0 failed** — conftest.py holds
- previously-failing fail-closed gate: 8 passed

**Standing rule this establishes:** before trusting any suite result, assert the
module under test resolves inside the intended repo. Add that to the tasklist
checks for every remaining item.

## 2. Re-home a value-free gate into the new repo  [DONE — `test_repo_value_free.py`]

State: was **zero value-free coverage of its own 73 source files and 6 markdown
files.** Now closed.

- 2a. DONE — `tools/rotator/tests/test_repo_value_free.py`, 5 tests. Placed in
      `tools/rotator/tests/` (not `tools/leakguard/tests/`) because it needs
      `git ls-files` and whole-repo scanning, and `leakguard` is the
      dependency-free bottom layer whose tests must not reach for repo git state.
      Imports the canonical `leakguard.credential_shapes`; copies nothing.
- 2b. DONE — per-file suppression trade-off preserved verbatim and documented in
      the docstring, as are the two non-portable halves that stay put.
- 2c. DONE — mutation-tested **four** ways, three of them mine rather than the
      subagent's, because a mutation test someone else ran is not evidence:
      1. `ghp_…` planted in `tools/phonebook/readers.py` → fails, names file+line
      2. `sk-…` planted in `docs/operations/pi5-install.md` → fails, names file+line
      3. `ghp_…` planted in root `README.md` → fails (only after my scope widening)
      4. `CREDENTIAL_SHAPES` truncated to 3 → the vacuity guard fires

Scope widened past what was handed to the subagent: it had left the three
per-module `README.md` files out of scope, reasoning that the original gate only
scanned "prose docs". All three are clean (0 hits), and they are the single most
likely place a credential *example* gets pasted, since they document usage. A
mutation planted in `README.md` is caught only because of this change. In scope
now: **73 source + 7 markdown = 80 files.**

One gap I found and closed: nothing in the file would notice if
`CREDENTIAL_SHAPES` were emptied upstream — every file would scan clean against
zero patterns and the gate would report a perfect run. `leakguard`'s own suite
asserts the label list strictly so a truncation is not silent overall, but a
security gate should not depend on a sibling package's test to not be vacuous.
`test_scope_is_nonvacuous` now asserts a shape-count floor (mutation 4).

6 suppressions, each with a specific reason; `test_suppressions_are_not_stale`
keeps them from rotting. The one a reviewer should actually eyeball is
`.gitlab-ci.yml` (a `glpat-` positive control fed to `redact()` to prove masking
fires). Fingerprinted, value never printed: tail is **strictly sequential**
`23456789`, zero entropy, in a `redact()` self-check. Synthetic, as claimed.

The six `test_manifest_value_free.py` skips remain skips. They are *correct* as
skips; what was wrong was calling them evidence (item 3).

VERIFY: 862 passed / 6 skipped, all three modules. Was 857/6.

## 3. Correct the "6 honest skips" claims  [DONE]

State: I wrote this and it was false. The skips are vacuous in this repo.

- 3a. DONE — MR !4 description updated. Names the six, states that one of them is
      `test_manifest_contains_no_credential_material`, and says plainly that
      "honest" was a claim I made without checking what they skipped on.
- 3b. DONE — `docs/architecture/migration-plan.md` corrected in place, with the
      same correction and a pointer to the gate that closes the real gap.
- 3c. Commit messages are immutable; MR description and plan are the correctable
      surfaces. History not rewritten. The commit that adds the gate states the
      correction in its own message, so the claim is corrected forward too.

VERIFY: no unqualified "honest skip" claim remains on either surface.

## 4. Re-point infra-manager's manifest gates IN PLACE  [NOT A MOVE]  [DONE - infra-manager MR !588]

State: **must not be deleted and cannot move.** The manifest gates are the only
live checks on the real `secrets-manifest.yaml`, which stays in infra-manager.
They must be re-pointed where they are.

### 4g. NEW — the real access control lives OUTSIDE the repo  [found during 4]

`pandaops.safety` keeps `SECRET_PATH_ALLOWLIST` in
`~/.config/opencode/plugins/safety.ts` — **not version-controlled**, and the
in-repo drift test `pytest.skip()`s when the file is absent *because it is
expected to be absent on CI runners*.

That combination is a quiet failure of the worst kind, and it is the actual
control rather than a test of it:

- The allowlist hardcodes `tools/rotator/secret_rotator/`, `tools/rotator/tests/`
  and `tools/phonebook/`. Slice 3 deletes all three.
- Delete them and the plugin **denies agents read/write on the phonebook
  source** — the same failure class as the original 20-block incident
  (2026-09-27) that made the manifest unreadable and unenrollable.
- CI cannot catch it: the drift test skips exactly where the plugin is missing.

So the re-point is not optional polish, it is the migration's load-bearing
security step, and it is the one step whose artifact is not in git. It must be
re-pointed to the submodule paths (`vendor/phonebook/tools/…`) **and** the CI
blind spot closed, or the gap moves rather than closes.

Note the shape of this: the thing that enforces the value-free policy is
machine state, checked by a test that skips on the one system where machine
state does not exist. Worth asking whether the allowlist should live in the repo
and be generated from it, rather than the reverse.

### 4a–f. Repointing inventory

Six CI jobs carry 32 references, plus the pre-commit gate and the manifest's
`policy_template:` entries.

- 4a. 18 `tools/phonebook` + 16 `tools/rotator` refs in `.gitlab-ci.yml`.
- 4b. `gates.sh:51-81`; line 57's hint omits leakguard.
- 4c. 3 `policy_template: tools/rotator/policies/…` manifest entries (72, 1910, 1961).
      Note: `policies/` did NOT move to the new repo — it is infra-manager
      deployment data, so these entries may legitimately stay.
- 4d. **Quiet-failure hazard:** `changes:` filters naming deleted paths match
      nothing → the job stops running → it reads green while `allow_failure: false`
      keeps everyone believing it is enforced. 3 of 4 filters in
      `redact-regex-drift-check` name `tools/phonebook/redact.py`.
- 4e. Strengthen `redact-regex-drift-check`: compare `REDACT_PATTERNS` label sets
      by import, not `re.findall(r'"([A-Z][A-Z0-9_]+)"', t)`. Keep
      `allow_failure: false`.
- 4f. Parked tests that must be *retained* in infra-manager, not moved:
      `test_allowlist_anchoring.py`, `test_schema_host_literal_sync.py`.

VERIFY: infra-manager suite green on a clean tree, manifest gates actually run
(count, do not assume), drift gate still catches a real divergence.

### What item 4 actually turned out to be

Recorded because the tasklist's own scoping was wrong in four ways, and each
changed what had to be done.

**4d was worse than "the job stops running."** A `changes:` filter naming a
deleted path matches nothing, so the job is not merely silent — GitLab creates no
job at all, and `allow_failure: false` on an absent job reads as enforced.
Separately, a **submodule bump reports the gitlink path itself**, so
`vendor/phonebook/**/*` alone would not have matched either.

**The submodule does not authenticate itself in CI (found by running it, not by
reading it).** All six jobs failed on the first pipeline after the re-point:

    fatal: could not read Username for 'https://gitlab.pandaops.dev'

Both repos are private and a submodule clone does not automatically authenticate
with `CI_JOB_TOKEN`. `GIT_SUBMODULE_STRATEGY` cannot fix this either — it clones
at checkout time, before any job script runs, so there is nowhere to install a
credential. Each job now calls a shared `.phonebook-submodule` snippet that
installs an `insteadOf` rewrite, fails closed if the token is unset, and asserts
`leakguard/redact.py` and `secret_rotator/cli.py` exist afterwards. Without that
assertion a job whose clone silently yielded nothing would install nothing and
pass vacuously — the exact failure mode this migration exists to prevent.

**4g was not a path swap; the anchor could not reach submodules at all.**
`insideRepoCheckout()` in safety.ts compared the candidate's **nearest** ancestor
`.git` against ours. For anything under `vendor/phonebook` that is the
submodule's own gitdir, so no submodule path could ever be allowlisted — the
re-point would have "succeeded" while agents were still denied the source.
Fixed by walking ancestors with a single-level `commonDirAt()`. Crossing a
foreign `.git` is permitted only when its gitdir is managed by this repo (under
`<ours>/.git/modules` or `/worktrees`, the signal git itself uses), because
otherwise `git init` anywhere in the tree would inherit the manifest exemption.
An undeclared nested clone and an unresolvable `.git` are both hard boundaries.

The tasklist's closing question — *should the allowlist live in the repo and be
generated from it?* — is **still open and now more pointed**. The plugin is not
version-controlled, and the one test that would catch drift `pytest.skip()`s
exactly where the plugin is absent. Neither fact changed.

**The inventory was incomplete: 4 was not only CI.** Runtime consumers not
listed here:

  - `scripts/rotator-runner.sh` — a **live launchd agent** (daily 09:30, last run
    2026-09-28), not just a CI job. It activated a venv at
    `tools/rotator/.venv` (inside the directory item 5 deletes) and `cd`'d into
    `tools/rotator` to run the CLI. The venv moves to `~/.cache/rotator/venv`: a
    venv under `vendor/phonebook` would be destroyed by any submodule re-init
    and cannot be tracked, so its breakage would be invisible until a rotation
    silently failed.
  - `scripts/install-phonebook.sh`, `scripts/revendor-phonebook-redact.sh`,
    `scripts/generate_pattern_table.py` — all named the old paths. The re-vendor
    script carried its own copy of 4e's weak regex; it now calls
    `scripts/check_redact_drift.py`, so the script and the CI gate cannot
    disagree about what parity means.

**4e was confirmed exploitable, not merely fragile.** Dropping
`ANTHROPIC_API_KEY` from the runtime list while leaving the name quoted in a
comment gave the scrape 20 labels against the runtime list's 19 — and the job
passed. `scripts/check_redact_drift.py` imports both sides and also refuses an
empty mirror, because `exec_module` on a 0-byte file raises nothing and would
otherwise degrade into "the vendored side has zero patterns" and blame the SoT
for an empty download.

### Correction to infra-manager commit 49c499d

That commit recorded three gates as **additions** while the originals stayed in
`tools/rotator/tests/` — each existed twice, and its message described a move
that did not happen. Found because the duplicate's positive control tripped the
allowlist gate. Fixed in `fa9f8bf`; the delta between old and new copies was
only the intended edits.

### Merge hazard, resolved

`docs/lessons-learned.md` conflicted on merging `origin/main`. HEAD carried
178-183; main carried 175-177 and 184-194. A side-pick loses 6 or 14 lessons —
the exact loss Lessons 191 and 194 document. The union is 167-194 with no
numbering gaps. Resolved by taking main's 22 lessons as the spine and grafting
HEAD's six at numeric position. **Verified by content, not line count or
ancestry:** 28/28 lesson bodies byte-identical to their source side, zero lost
from either side, result equals the set union exactly.

### Verification actually performed (not assumed)

| check | result |
|---|---|
| retained gates `tests/security/` | 24 passed |
| `tools/rotator/tests` + `tools/phonebook/tests` | 861 passed |
| drift-checker self-comparison | OK, 20 labels |
| `generate_pattern_table.py --check` | ok |
| `.gitlab-ci.yml` parse, all 6 phonebook jobs | 9 jobs; 0 stale change-paths |
| safety.ts allow/deny through the plugin | 14/14 |
| rotator-runner guards (venv missing, submodule missing) | both refuse |
| rotator-runner happy path vs 2026-09-28 log | identical output |

The rotator count moved 738 -> 715 during item 4; 738-715=23 is exactly the
8+6+9 tests in the three relocated gates.

**Known coverage gap:** `scripts/generate_pattern_table.py` has no test
referencing it in either repo; its guard and smoke path were exercised directly.
That is a real gap, not a clean bill of health.

**Not verifiable locally:** the authenticated submodule clone. Local credentials
get 404 on `pandadevops/phonebook`, so only CI can prove that path.

## 5. Remove infra-manager's in-repo copies  [LAST]  [MR !590, branch feat/phonebook-delete-in-tree-copies]

State: not started. **Gated on 1-4.** 20 phonebook + 133 rotator tracked files.

- 5a. Delete `tools/phonebook/` and `tools/rotator/`.
- 5b. infra-manager consumes the new repo. Its rotator keeps running, so its
      `cli.py` / `sys.path` story must be decided deliberately, not inherited.
      Item 1 is the evidence for what that decision has to be.
- 5c. `pandaops.safety` blocks `rm -rf` — use `mv` to a temp dir.

VERIFY: infra-manager green; `phonebook` + `secret-rotate` still run from the
installed new-repo venv; manifest gates still live and still pass.



### Item 5 deployment (live rotator moved to the new layout, 2026-09-30 ~21:00 CST)

**Chosen form: dedicated production checkout** (user decision). The canonical
`~/infra-manager` checkout sits on another lane's branch
(`feat/plane-linear-migration`, pre-!588) and was not touched.

- New checkout: `~/rotator-run` — main @ `7ff87f9`, submodule pinned `795adc8`,
  populated via the same HTTPS+keychain path local clones use.
- Venv built at `~/.cache/rotator/venv` (exactly the runner script's own
  fail-loud recipe); `secret_rotator` and `leakguard` both resolve inside the
  pinned submodule.
- **State migration was mandatory and was missed by the plan:** the CLI resolves
  the state dir as `<manifest dir>/tools/rotator/.state`, so the fresh checkout
  started with an EMPTY state dir — the dry-run therefore claimed
  `psi-api-key-vm2` was 42 days overdue ("auto" verdict). Running `--auto` from
  an empty state would have re-rotated live secrets. All 93 state+lock files
  were copied (never read) from the canonical checkout before any `--auto` run.
  Post-copy parity proven: the plan now reads `in-flight (resume manually)`,
  skipped — identical to production.
- **launchd repoints** (plists edited, then bootout+bootstrap):
  - `dev.pandaops.rotator-runner` (daily 09:30 + leak-buffer WatchPath): added
    `ROTATOR_REPO=/Users/d8vee/rotator-run`.
  - `dev.pandaops.rotator-bridge` (uvicorn :8765): `ROTATOR_BIN` →
    `~/.cache/rotator/venv/bin/secret-rotate`, `ProgramArguments` cd →
    `~/rotator-run/tools/rotator-bridge`.
- **Verified live:** bridge `/healthz` ok (`allow_rotate: false`), `POST /list`
  returned 111 secrets through the new venv's `secret-rotate`. Runner is
  registered with the 09:30 calendar; with current state it will skip both due
  items (resend unsupported, psi in-flight) — parity, nothing rotates.
- The old layout remains untouched on disk (canonical checkout's
  `tools/rotator/.venv`, old code) but nothing points at it anymore.

### Item 5 deployment — correction (2026-10-01): the runner repoint was incomplete

The claim above that "nothing points at it anymore" was **wrong for the
runner**. The runner plist's `ProgramArguments` still executed
`$HOME/infra-manager/scripts/rotator-runner.sh` — the OLD script on the other
lane's checkout — with only the `ROTATOR_REPO` env var added. Consequences,
discovered from the first real calendar run (2026-10-01):

- The Mac was asleep at 09:30; launchd coalesced the missed calendar event to
  09:39 on wake. The tick ran from the OLD script, which honors `ROTATOR_REPO`
  (so `REPO=~/rotator-run`) but assumes the old layout: it looked for
  `~/rotator-run/tools/rotator/.venv` (deleted by !590), never activated
  anything, and invoked base homebrew python → `ModuleNotFoundError:
  secret_rotator`, cadence exit 1. **No rotation occurred** (safe failure —
  both due items are skip-verdicts anyway), and the Pi5 manifest scp still ran.
- The old script has no fail-loud guard and no operator notification: a failed
  cadence pass is log-only. It also wrote the cadence stamp around the failed
  pass, suppressing same-day retries. The NEW script's guards
  (submodule-unpopulated FATAL, venv-missing FATAL, both with Telegram notify)
  exist precisely because of this failure mode — they just weren't running.
- **Fix (10:00 CST):** `ProgramArguments:2` →
  `$HOME/rotator-run/scripts/rotator-runner.sh`, then bootout+bootstrap.
- **Verified (10:04):** launchd-clean-env tick with `ROTATOR_REPO` +
  `ROTATOR_CADENCE_HOUR` override → exit 0, `due 2 / rotated 0 / skipped 2`
  (resend unsupported, psi in-flight), Pi5 sync done, cadence stamp rewritten
  by the new script (which stamps after the pass). The submodule-unpopulated
  FATAL guard was also proven live in the same session (a tick without
  `ROTATOR_REPO` defaulted to the canonical checkout and refused loudly).
- The plist's `StandardOutPath` (`/tmp/rotator-runner.*.log`) is vestigial:
  the script logs to `~/Library/Logs/rotator-runner.log`. Empty `/tmp` logs are
  expected, not a symptom.
- **Known limitation:** cadence fires only when `date +%H` equals
  `ROTATOR_CADENCE_HOUR` (9). If the Mac sleeps through the whole 9 o'clock
  hour, launchd still runs the tick on wake but the hour-gate suppresses
  cadence for that day (leak-buffer WatchPath rotations are unaffected).

Lesson: an env-var-only repoint is not a repoint when the entrypoint script
itself must change — verify the whole `ProgramArguments`, and verify a
scheduled job's first real firing, not just its registration. The manually created
pipeline 4670 (for 7ff87f9) ran `phonebook-sentinel-redact` — its first CI
execution ever — and it passed against the pinned submodule. The "fires on
next gitlink bump" caveat is moot; the job is proven. `deploy-atlas` stayed
unplayed (manual by design; same precedent as pipeline 4606).

**Atlas deployment flag (for infra-engineer):** item 5 repointed
`bot_manager/services.yaml` — live runtime config read by the bot
(`bot_manager/plugins/svc.py`) — so whichever atlas-side checkout the bot
container mounts needs a pull of main + `git submodule update --init` before
the rotator `cli` endpoint (now `vendor/phonebook/tools/rotator/secret_rotator/cli.py`)
resolves. Until then the bot's rotator CLI surface is stale/broken on atlas.
Pipeline 4670's `deploy-atlas` job (manual) is the deploy mechanism.

**Pi5 bot-manager checked 2026-10-01 09:35 — NO migration impact.** Its
deployment copy (`/home/d8vee/server_manager`, not a git repo, last touched
2026-05-06, no `tools/` tree at all) still carries the pre-migration
`services.yaml` with the old cli/manifest endpoint paths — but those never
resolved on Pi5 even before the migration, and the container sets no
`ROTATOR_*` env, so `ROTATOR_MODE` defaults to **disabled** and the plugin
returns its friendly "wire me up" message. The rotator path designed for Pi5
is `ROTATOR_MODE=http` → the rotator-bridge on the Mac, which IS repointed and
verified. General staleness of that May deployment copy is pre-existing drift
owned by backend-engineer/infra-engineer, not a phonebook-migration item.

**Pi5 /tmp leftovers — RESOLVED by reboot:** Pi5 came back 2026-10-01 09:24;
`/tmp` was cleared on boot. A `find` across `/tmp` and `/home/pi` found zero
`pb-test-venv*` / `pb-e2e-*` remnants. Nothing else was waiting on Pi5.

**Anomaly logged:** the !590 merge commit `7ff87f9` got NO push pipeline from
GitLab (workflow rules allow main; no `[skip ci]`; `last_pipeline: None` ~25 min
after merge — first time this has happened in this work). Manually created
pipeline 4670 for main's HEAD to force the proof. If pipelines silently stop
being created after merges, that is an instance-side (sidekiq) issue, not a
repo issue.

### What item 5 found that the plan did not know

**`tools/rotator/.state/` is LIVE and untracked, and it is the CLI's
compiled-in default location.** `secret_rotator/cli.py:895` resolves the
state dir as `<manifest dir>/tools/rotator/.state`; the manifest stays at
infra-manager's root, so `tools/rotator/.state/` is where rotation state
must live. It holds `psi-api-key-vm2.json` + its lock right now. It is
gitignored, so `git rm` left it alone — but a wholesale `mv tools/rotator`
would have destroyed it. Kept. Moving it later is a phonebook-repo CLI
change plus a data migration, not a local deletion.

**`bot_manager/services.yaml` (live runtime config) still pointed at the
dying trees.** The tasklist's inventory missed it. Its rotator `cli`
endpoint now names `vendor/phonebook/tools/rotator/secret_rotator/cli.py`,
and its `manifest` endpoint named `tools/rotator/policies/manifest.yaml` —
a path with **no entry in git history** (already stale before this
migration) — now points at the real `secrets-manifest.yaml`.

**`opencode/plugins/safety/index.ts` is a stale in-repo copy of the
deployed plugin** — 162 lines behind `~/.config/opencode/plugins/safety.ts`
before this, including everything from item 4g. The tasklist treated the
plugin as out-of-repo only. It is synced now (repo copy ← deployed file,
the verified runtime); if the deployed file is the real SoT, the repo copy
must be re-synced on every change or it will drift silently again.

**`phonebook-sentinel-redact` has never executed in CI.** Its `changes:`
filter is gitlink/phonebook-tree based; every pipeline so far — MR or
post-merge — carried no such diff, so the job was simply not created. It
will fire on the next submodule bump, not before. Its command matches
jobs that run green in shape, and the test passes locally against the
pinned submodule — but "it would have run" is not "it ran".

## 6. Shim removal  [DECIDED: delete, per stated contracts]  [DONE: phonebook MR !6 merged 6213dd4; infra-manager !591 merged 561e80e]

`tools/phonebook/redact.py` and `tools/rotator/secret_rotator/credential_shapes.py`.

- No production code imports either (verified by grep).
- `phonebook/redact.py` docstring: "Kept until slice 2 lands the rotator
  importing `leakguard.redact` directly. Delete it then, not before." Slice 2 has
  landed. **The contract says delete.**
- `credential_shapes.py` docstring names two gates; only one imports it, and the
  second file does not exist in the new repo. The docstring is describing
  infra-manager and is wrong here.
- Deleting `test_redact_shim.py` with the shim is correct: those 4 mutation-tested
  guards exist to protect the shim. Once it is gone they are meaningless.
- **CAUTION:** infra-manager's rotator does `from phonebook.redact import redact`.
  Deleting the new repo's shim breaks that until item 5 lands. Sequence 6 AFTER 5,
  or delete together with 5.
- **CAUTION 2:** `tools/phonebook/baseline_parse.py` has its own deliberately
  narrower `redact()`. It is NOT the shim and does NOT get deleted.

VERIFY: full suite green, shim files gone, `phonebook.redact` import raises,
redaction behavior unchanged (20 labels).

---

## Ordering rationale

1 before everything — it is the only live security hole, not missing coverage.
2 before 3 — the correction must describe the *fixed* state, not the broken one.
4 before 5 — gates re-pointed before the paths they reference are deleted.
5 before 6 — deleting the shim breaks infra-manager's rotator until 5 completes.


## Housekeeping

> **Pi5 offline window:** Pi5 (192.168.0.242) is powered down at 20:00 CST nightly
> (confirmed offline 2026-09-30 20:17; back up 2026-10-01 09:24). Any Pi5 work —
> Pi5-side verification or anything hosted there — must finish before 20:00 local.
> The CI runner is NOT on Pi5 (pipelines run while it is dark), so GitLab pipelines
> are unaffected by this window. (An earlier version of this note said .245 — that
> is a different, unrelated host.)
>
> **RESOLVED 2026-10-01 09:30:** the `/tmp` leftovers (`pb-test-venv*`, `pb-e2e-*`)
> needed no manual cleanup — Pi5 rebooted at 09:24 and `/tmp` was cleared on boot.
> Full sweep (find across `/tmp` and `/home/pi`) found zero leftovers; disk 53% of
> 470G. Nothing else was waiting on Pi5.
### Item 6 (shim deletion) — how it actually went

- **"The two shims" was already half-stale.** Only one compat shim remained:
  `phonebook/redact.py` (phonebook repo). The rotator-side references died with
  item 5's tree deletion (old `tools/rotator/secret_rotator/cli.py` imported
  `phonebook.redact`; that file no longer exists anywhere).
- **phonebook MR !6** (merged `6213dd4`): deleted the shim + its 3-test guard;
  repointed the two redaction-semantics tests to `leakguard.redact` directly.
  Suite 858 passed / 6 skipped — exactly prior 861 minus the 3 guard tests.
- **infra-manager !591** (merged `561e80e`): pin bump 795adc8 → 6213dd4, stale
  suppression dropped, new suppression added for
  `vendor/phonebook/tools/rotator/tests/test_repo_value_free.py` — the phonebook
  repo's OWN value-free gate, first visible to the consumer scanner at this pin
  (the file moved into the phonebook repo in item 2, AFTER the old pin was cut —
  a latent gap the bump exposed, not a regression). Its justification strings
  enumerate credential-URL shapes, same class as `bash-leak-prevention.md`.
  Lesson: the gate scanner scans docs too, so a justification comment that
  spells out the URL-credential shape literally trips it — write
  justifications shape-free (name the shape's label, never its text).
- **policy_template resolution gate added** (the long-standing missing item):
  `tests/security/test_policy_template_resolution.py` — 3 tests, all 3 manifest
  entries must resolve manifest-relative into `tools/rotator/policies/` as JSON
  arrays, and the loader contract (`repo_root or Path.cwd()`,
  `provider.policy_template`) is pinned against the submodule's actual source so
  either side drifting breaks the gate instead of a rotation. Mutation-tested:
  renaming a template path to a missing file fails the gate.
  **Correction:** it was authored and verified during item 6 but NOT actually
  committed with !591 (only the suppression edit + pin bump landed there) — it
  went onto main via !592 (merge commit `6cbd05c`, pipeline 4679 green). Caught
  the same day: the worktree checkout back to main showed the file untracked.
- **Production checkout parity after item 6:** `~/rotator-run` pulled to
  `561e80e`, submodule at `6213dd4`, shim confirmed gone from the installed
  package, audit + dry-run re-verified (same parity: skipped 2, nothing
  rotates). No bridge/runner code changed, no service restart needed.
- **Live rotation state has a single owner now:** after the launchd repoints,
  `~/rotator-run/tools/rotator/.state/` is the ONLY state the runner and bridge
  touch. The 93-file copy left in the canonical `~/infra-manager` checkout is a
  frozen snapshot of that moment — do not rotate from there and do not "restore"
  from it without diffing timestamps first; the newer truth is `~/rotator-run`.
  When the `feat/plane-linear-migration` lane eventually syncs main, its stale
  `.state` is junk to delete, not data to preserve.
- **claude-config frozen-mirror verification is now CI-proven:**
  `redact-regex-drift-check` (which fetches claude-config's
  `lib/phonebook_redact.py` with `GITLAB_API_READONLY_TOKEN` and compares by
  importing both) went green in pipelines 4664 and 4670 — the one consumer
  previously "not verifiable locally" is now verified in CI on every relevant
  change.


