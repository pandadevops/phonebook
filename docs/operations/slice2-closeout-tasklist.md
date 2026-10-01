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

## 4. Re-point infra-manager's manifest gates IN PLACE  [NOT A MOVE]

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

## 5. Remove infra-manager's in-repo copies  [LAST]

State: not started. **Gated on 1-4.** 20 phonebook + 133 rotator tracked files.

- 5a. Delete `tools/phonebook/` and `tools/rotator/`.
- 5b. infra-manager consumes the new repo. Its rotator keeps running, so its
      `cli.py` / `sys.path` story must be decided deliberately, not inherited.
      Item 1 is the evidence for what that decision has to be.
- 5c. `pandaops.safety` blocks `rm -rf` — use `mv` to a temp dir.

VERIFY: infra-manager green; `phonebook` + `secret-rotate` still run from the
installed new-repo venv; manifest gates still live and still pass.

## 6. Shim removal  [DECIDED: delete, per stated contracts]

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
