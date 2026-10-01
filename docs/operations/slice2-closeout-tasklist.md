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

## 2. Re-home a value-free gate into the new repo  [MISSING COVERAGE]

State: **the new repo has zero value-free coverage of its own 75 source files
and 6 markdown files.**

- 6 gates in `test_manifest_value_free.py` skip in the new repo because the
  manifest stayed in infra-manager. `test_manifest_contains_no_credential_material`
  is among them.
- `test_allowlisted_trees_value_free.py` was parked, not re-homed. The *property*
  it guards is portable: tool docs and non-test source stay free of credential
  material, using the canonical `leakguard.credential_shapes`.
- The other two parked tests are correctly parked and stay in infra-manager:
  - `test_allowlist_anchoring.py` — drives the real `pandaops.safety` plugin
    against infra-manager's git common dir. No portable form.
  - `test_schema_host_literal_sync.py` — reads infra-manager's `CLAUDE.md` fleet
    table. No portable form.

Sub-items:
- 2a. Port the portable half: scan the new repo's tracked docs + non-test source.
- 2b. Preserve the original's stated trade-off (suppressions are per-file, so
      test fixtures are not line-gated). Do not silently widen or narrow it.
- 2c. Mutation-test: plant a credential-shaped string, confirm the gate fails.

VERIFY: gate green on the clean tree; fails when a shape is planted; the 6
manifest skips remain skips with an accurate reason (not "honest").

## 3. Correct the "6 honest skips" claims  [HONESTY]

State: **I wrote this and it is false.** Appears in the MR !4 description and in
a commit message. The skips are vacuous in this repo, not honest.

- 3a. MR !4 description — state what is actually true and where value-free
      coverage lives.
- 3b. `docs/architecture/migration-plan.md` — same correction.
- 3c. Commit messages are immutable; the MR description and plan are the
      correctable surfaces. Do not rewrite history.

VERIFY: grep both surfaces for "honest skip" — no unqualified claim remains.

## 4. Re-point infra-manager's manifest gates IN PLACE  [NOT A MOVE]

State: **must not be deleted and cannot move.** The manifest gates are the only
live checks on the real `secrets-manifest.yaml`, which stays in infra-manager.
They must be re-pointed where they are.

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
