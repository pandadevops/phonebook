# leakguard

Zero-dependency credential-shape detection and text redaction library (`stdlib` only; Python 3.11+).

`leakguard` is the foundational bottom layer of the `phonebook` monorepo:
- **`phonebook`** imports `leakguard.redact` to scrub regenerated index documents, CLI diagnostics, and every outbound MCP tool payload/error.
- **`secret-rotator`** imports `leakguard` to scrub persisted state/exception evidence, enforce fail-closed `PHONEBOOK.md` rendering, and gate repositories against accidental credential commits.
- External harnesses and hooks can vendor or install `leakguard` without pulling any third-party packages (`dependencies = []`).

---

## Modules & Public API

### 1. Output Redaction — `leakguard.redact`

Scrubs known token prefixes, bearer headers, URL-embedded credentials, secret assignments, Postgres connection strings, and high-entropy credential shapes out of arbitrary text before it reaches logs, Markdown artifacts, or MCP responses.

```python
from leakguard.redact import redact

safe_text = redact(raw_output)
```

Key properties:
- **Deterministic & stdlib-only:** safe to run inside pre-commit hooks, CI drift checks, exception handlers, and stdio wrappers.
- **False-positive hardened:** word-boundary anchored token rules and explicit exclusions for non-secret identifiers (such as hex git SHAs or UUID-like IDs where applicable).

### 2. Credential-Shape Detection — `leakguard.credential_shapes`

Single source of truth for what counts as credential material across manifest and repository value-free gates.

Two functions share the exact same `CREDENTIAL_SHAPES` registry:

| Function | Return Type | Intended Callers |
|---|---|---|
| `detect_credential_shape_hits(text)` | `list[tuple[str, int, int]]` — `(label, offset, length)` | **Recommended for all reporting, MCP, logging, alerts, and ledgers.** Value-free metadata only; matched text never leaves the function. Offsets are Python string indices. |
| `find_credential_shapes(text)` | `list[tuple[str, str]]` — `(label, matched_text)` | Internal compatibility and hermetic unit-test parity assertions only. **Never serialize or log its output.** |

```python
from leakguard.credential_shapes import detect_credential_shape_hits

hits = detect_credential_shape_hits(document_text)
for label, offset, length in hits:
    print(f"Detected {label} at char offset {offset} (len={length})")
```

---

## Placeholder-Awareness Invariant (Load-Bearing)

A naive regex scanner manufactures false security incidents when scanning manifest templates such as `value_template` or verifier headers.

Every `CREDENTIAL_SHAPES` rule that could match a templated slot explicitly rejects `{`-delimited placeholders via `(?!\{)` lookaheads so legitimate templates remain legal while literal credentials fail the gate:
- Legal template: `postgresql://app_user:{value}@db.example.internal:5432/app`
- Legal header template: `Authorization: Bearer {{ secret_value }}`

Before adding or editing any pattern in `credential_shapes.py`, verify both:
1. A real-shaped fixture triggers the pattern.
2. A `{placeholder}` or `{{ template }}` fixture does **not** trigger the pattern.

---

## Testing

```bash
pytest tools/leakguard/tests -v
```
