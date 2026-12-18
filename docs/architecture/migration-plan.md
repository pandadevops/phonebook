# Migration plan — three modules, one canonical repo

> **Status update (2026-12):** Slice 1 (`tools/leakguard/`) and Slice 2 (`tools/rotator/`) are **merged and active on `main`**, alongside `phonebook-mcp` (`tools/phonebook/mcp_server.py`), value-free shape detection (`detect_credential_shape_hits`), rotator evidence redaction, and bundled `phonebook` / `rotator` skills (MRs !15–!21). Retain the historical notes below as the extraction record; see [`phonebook-capabilities.md`](phonebook-capabilities.md), [`../USER_MANUAL.md`](../USER_MANUAL.md), and the module READMEs for current capabilities and remaining Slice 3 / public-release decoupling work.

Status at authoring (2026-09-30): in progress. This repo (`pandadevops/phonebook`) is the source of truth for
all three modules. `infra-manager` becomes a *consumer*, not a second copy.

## Module layout

The three modules are layered by what they import, not by what they are called.
The layering was read out of the code, not chosen — see "Why this order" below.

```
  leakguard      redact.py · credential_shapes.py · blast_radius.py
      ↑          stdlib only. No import of phonebook or rotator.
  phonebook      cli · resolve · readers · baseline_parse
      ↑          imports leakguard.redact to scrub regenerated output.
  rotator        engine · providers · consumers · verifiers
                 imports phonebook (to regen the index) and leakguard.
```

| Module | Path | Package | Console script |
|---|---|---|---|
| leakguard | `tools/leakguard/` | `leakguard` | — |
| phonebook | `tools/phonebook/` | `phonebook` | `phonebook` |
| rotator | `tools/rotator/` | `secret_rotator` | `secret-rotate` |

Module 3 was named `leakguard` provisionally. It is a directory name and an import
root; renaming later is a one-line import change across three files.

### Why this order

Import direction is a hard constraint, not a preference:

- `redact.py` was living *inside* phonebook, but its only consumer outside
  phonebook is the rotator (`secret_rotator/cli.py:87` →
  `from phonebook.redact import redact`). That made the lowest-level, most widely
  vendored module the one buried in the middle package. Moving it down removes
  the inversion instead of encoding it.
- `credential_shapes.py` imports only `re`.
- `blast_radius.py` imports only stdlib, and its own module docstring already
  asserts: *"This module imports nothing from engine.py, providers, consumers,
  or verifiers."* That assertion was the signal it belonged at the bottom.

## The three consumers that must be repointed

Extracting `redact.py` does not finish the job. Three places read it as a file
path or vendor a copy, and each will silently rot if forgotten:

1. **`pandadevops/claude-config`** vendors it at `lib/phonebook_redact.py`.
   Guarded by `redact-regex-drift-check` in infra-manager, which is
   `allow_failure: false` (PAN-793). This repo becomes that gate's SoT; the
   gate's `changes:` filter and diffed path move from
   `tools/phonebook/redact.py` to `tools/leakguard/redact.py`.
2. **`.githooks/gates.sh:57`** — infra-manager's pre-commit phonebook-regen
   gate. Requires `secret-rotate` on `PATH` and fails closed if absent.
3. **`.gitlab-ci.yml`** — 16 `tools/phonebook` references in infra-manager, plus
   jobs that open the file by literal path (`.gitlab-ci.yml:317`).

## Slice order

Each slice leaves **both** repos green. Nothing is deleted from infra-manager
until its replacement is proven in the Pi.

### Slice 1 — land `leakguard` (lowest layer, lowest risk)
- `tools/leakguard/` with `redact.py` (moved verbatim) and
  `credential_shapes.py` (moved verbatim).
- `tools/phonebook/redact.py` becomes a **re-export shim**, not a copy. This is
  the load-bearing choice: the repo's own doctrine is "one definition, two
  callers", and a transitional copy would be exactly the drift shape
  `credential_shapes.py` was written to kill.
- Rehome the redact tests, plus a new `test_credential_shapes.py`.
- phonebook's `pyproject.toml` gains the leakguard dependency; the installer
  installs every `tools/*` module that has a `pyproject.toml`.
- `blast_radius.py` is **deferred to slice 2** — see "Not yet movable".

### Slice 2 — land `rotator` — DONE (see "Slice 2 findings")
- `tools/rotator/` with the `secret_rotator` package (~10k LOC src, ~11k LOC
  tests) and `blast_radius.py`.
- infra-manager's rotator becomes a pinned dependency. The `parents[2]`
  path-math fallback at `secret_rotator/cli.py:101` and the literal-path
  consumers are handled here.

`blast_radius.py` moves **with the rotator**, not down to `leakguard`. The
earlier draft of this plan put it in the bottom layer on the strength of its
docstring ("imports nothing from engine.py, providers, consumers, or
verifiers"). That reasoning was about a *dependency* property, not a *layer*
property, and it gets the answer wrong twice: `leakguard` would come to own a
module nothing in `leakguard` uses, and the user's own definition of module 3 —
"leaky shape detectors + blockers around the coding harness" — does not
describe a TypeSafe rotation advisory. It is rotator feature code that happens
to be dependency-free. Depend on that property; do not relocate on it.

Scoped, not started. The move is mostly mechanical — a scan for infra-manager
paths inside `secret_rotator/*.py` found **none**. What looks like coupling is
convention, and `paths.py` already argues for it:

- `secrets-manifest.yaml`, resolved by walking up from cwd. Deliberate: a
  linked worktree keeps its own manifest and a rotation run must read that copy.
- `docs/security/PHONEBOOK.md`, written relative to the manifest. An output
  convention, not an infra-manager path.

Four real touch points:

| # | Location | Change |
|---|---|---|
| 1 | `secret_rotator/cli.py:87-107` | Import `leakguard.redact` directly. The `except ImportError` fallback checks `tools_dir / "phonebook" / "redact.py"` and its error tells the user to `pip install -e tools/phonebook` — both become wrong, and a fallback that lies about where the file is is worse than none. |
| 2 | `tools/rotator/pyproject.toml` | Add `leakguard` + `phonebook` deps. If both are declared, the #1 fallback becomes near-dead code; decide whether to keep it as a boot-time diagnostic or drop it. |
| 3 | `.gitlab-ci.yml:317` | Reads `tools/phonebook/redact.py` by literal path. |
| 4 | `.githooks/gates.sh:57` | Needs `secret-rotate` on PATH; its hint says `pip install -e tools/rotator -e tools/phonebook`, missing leakguard. |

On #3 — the drift gate fetches the claude-config vendored copy over the API and
regex-scrapes labels out of both files:

```
re.findall(r'"([A-Z][A-Z0-9_]+)"', t)
```

That matches *any* uppercase string literal in the file, not just label
positions, so it both over-matches (false alarms on docstrings and comments) and
can miss a label written differently. Now that the SoT is importable, the gate
should import both files and compare `REDACT_PATTERNS` label sets directly.
The `allow_failure: false` strictness (PAN-794) is worth keeping.

### Slice 3 — flip infra-manager, then delete

Gated on the Pi running the *installed* rotator. Not on this repo being green.

### The inventory (exact, as of 2026-09-30)

`.gitlab-ci.yml` — 18 refs to `tools/phonebook`, 16 to `tools/rotator`:

| Lines | What | Becomes |
|---|---|---|
| 121, 125, 145, 152, 186, 194, 330, 334 | `changes:` filters on `tools/phonebook/**/*` | path filters against the new repo — or drop them; the drift this guarded is now cross-repo |
| 129, 158, 194, 334 | `pip install [-e] tools/phonebook` | `pip install -e tools/rotator` pulls it in; but it declares `leakguard`, which is **not on PyPI**, so a bare `pip install -e tools/rotator` now fails |
| 276, 281, 296, 300 | `changes:` on `tools/phonebook/redact.py` | `redact.py` lives in the new repo now; a filter on a deleted path silently never matches |
| 316 | reads `tools/phonebook/redact.py` by literal path | fetch the SoT from this repo over the API, as the job already does for the vendored copy |
| 337 | `pytest tools/phonebook/tests/test_sentinel_redact.py` | already covered here; drop the job |

`changes:` filters are the quiet failure. A filter naming a path that no longer
exists matches nothing, the job stops running, and it looks green because a job
that does not run is not a job that fails.

`.githooks/gates.sh:51-81` — the phonebook regen gate. Line 57's hint
(`pip install -e tools/rotator -e tools/phonebook`) is already wrong: it omits
leakguard. The gate needs `secret-rotate` on PATH and fails closed without it,
so it keeps working once the rotator is installed — the hint is what needs
fixing, not the logic.

`secrets-manifest.yaml` — three `policy_template: tools/rotator/policies/…`
entries (see slice-2 finding #2). These are the only breakage that would not
show up in CI at all.

### Also worth doing while in there

`redact-regex-drift-check` scrapes labels with
`re.findall(r'"([A-Z][A-Z0-9_]+)"', t)`. That matches any uppercase string
literal — docstrings, comments — not just label positions. Now that the SoT is
importable, compare `REDACT_PATTERNS` label sets directly, the way
`leakguard-selfcheck` does for its own label set. Keep
`allow_failure: false` (PAN-794).

There is deliberately **no** cross-repo parity job in this repo yet. Writing one
that fetches the claude-config copy needs a CI token this project does not have,
and a job named after a guarantee it does not provide is worse than no job — it
reads as coverage that is not there. Until the gate is moved here properly in
slice 3, parity is enforced by infra-manager's `redact-regex-drift-check`,
comparing against a copy that is byte-identical to
`tools/leakguard/redact.py` here (verified by SHA-256).

## Not yet movable

`typesafe_blast_radius.py`'s *module* is stdlib-only and moves in slice 2, but
its **test** does not:

```
tools/rotator/tests/test_typesafe_blast_radius.py
  :16  from secret_rotator.schema import Consumer, Location, Provider, Verify
  :342 from secret_rotator.cli import app
```

It cannot move ahead of the rotator package, so blast_radius lands with the
rotator and is not a slice-1 candidate. Found by checking imports, not by
assuming the docstring's claim extended to the tests.

## Slice 2 findings

Moving the rotator surfaced three things the code scan could not have.

### 1. A security test went vacuous, and only the test run caught it

`test_phonebook_regen_fails_closed_without_the_redactor` blocks `phonebook` in
`sys.modules` and asserts `_load_redact()` raises rather than returning a no-op.
It guards the property that a missing redactor **aborts** the render instead of
writing an unredacted `PHONEBOOK.md` — a control that previously failed open in
production.

After the move the test blocked a module nothing imports any more, so the
assertion passed for the wrong reason: `_load_redact()` legitimately found
`leakguard` and returned. The test was green and meaningless.

It only surfaced because the suite was *run*. A grep for `phonebook.redact`
showed the remaining references were all prose. Re-pointed at `leakguard`, then
mutation-tested: reintroducing the fail-open `return lambda t: t` makes it fail
again. A security test that has never been shown to fail is not evidence.

### 2. `policies/` is infra-manager deployment data, and the manifest says so

`tools/rotator/policies/{cf-zone-read,cf-pages-edit}.json` look like package
data. They are not: `providers/cloudflare.py:_load_policy` resolves
`root / provider.policy_template`, where `root` is the **consuming checkout**.
`secrets-manifest.yaml` names them three times, by infra-manager-relative path:

```
policy_template: tools/rotator/policies/cf-zone-read.json
```

So they are infra-manager's Cloudflare policy templates that happen to sit in
the tools tree. Left in place, they work; deleted in slice 3, three rotation
entries start raising `FileNotFoundError` **at rotation time** — no CI failure,
no import error, nothing until someone rotates a Cloudflare token.

Not carried into this repo. Slice 3 must repoint the manifest and decide where
they live.

### 3. Three test files are infra-manager gates, not rotator tests

`test_allowlist_anchoring.py`, `test_allowlisted_trees_value_free.py`, and
`test_schema_host_literal_sync.py` scan infra-manager's `pandaops.safety`
allowlist, its `secrets-manifest.yaml`, and its `CLAUDE.md` fleet table. In this
repo they had nothing to scan and failed on missing premises — and unlike the
harness-plugin tests, they carried **no skip guard**, so they failed rather than
skipping. Left in infra-manager, where they do their real job.

`test_manifest_value_free.py` is mixed: its two redactor tests are rotator
properties and stay (one of them is finding #1); its six manifest scans skip
because the manifest stayed in infra-manager
(`manifest not present at .../secrets-manifest.yaml`).

**Correction.** This paragraph originally said those six skips were "honest".
That was wrong, and the word was doing a lot of unearned work. One of the six is
`test_manifest_contains_no_credential_material` — the gate that keeps real values
out of the manifest. A skip that skips the manifest's own credential check
reports nothing about this repo; it is vacuous here, not honest. I wrote the
claim without checking what the six actually skipped on.

The gap that description concealed was real, though, and it was not a reporting
nit: `test_allowlisted_trees_value_free.py` had been **parked rather than
re-homed**, so this repo had no value-free coverage of its own 73 source files
and 6 markdown files. That is now closed by
`tools/rotator/tests/test_repo_value_free.py` (5 tests, mutation-tested: planting
a `ghp_…` shape in rotator source, a `sk-…` shape in `docs/`, and a `ghp_…`
shape in a per-module README each fail the gate naming file, line and shape).

The manifest gates themselves are not lost. The manifest stays in infra-manager,
so its gates stay there — they remain the only live checks on the real
`secrets-manifest.yaml`. The six skips in this repo are correct *as skips*; what
was wrong was calling them evidence.

## Found while doing slice 1 — not fixed, deliberately

`tools/phonebook/baseline_parse.py:32-54` defines a **third** `redact()`: a
hand-rolled six-regex `_REDACT` list shadowing the canonical one. It is the same
"two authoritative-looking copies of one rule" shape, and it is the weakest of
the three.

It is **not** folded in here, because canonical `redact` is not a superset:

| pattern | `baseline_parse` | `leakguard.redact` |
|---|---|---|
| `sk-ant-…` | `{1,}` | `{20,}` |
| `glpat-…` | `{1,}` | `{20,}` |
| `glrt-…` | `{1,}` | `{20,}` |
| base64 blob | `{20,}` | `{40,}` |
| `ENV_SECRET_ASSIGNMENT` | absent | present |
| `POSTGRES_CONNSTR` | absent | present |
| `CF_API_TOKEN` | absent | present (FP-filtered) |

Canonical is broader on 4 shapes and **narrower on base64**. Swapping it in
would silently *reduce* scrubbing for 20–39 character base64 runs — a
regression dressed as a cleanup, in the one function whose job is preventing
values from reaching output. It needs its own change with its own test, not a
drive-by in a migration slice.

## Open, deliberately unresolved

- Whether `phonebook.redact` keeps a shim indefinitely or is deleted at the end
  of slice 2. The shim is what makes slice 1 safe; whether it is *also* the
  end state is a call for after the rotator is consuming `leakguard` directly.
- `phonebook use` (secret retrieval) stays Mac-only. Only the value-free
  metadata verbs are portable, and nothing in this plan changes that.
