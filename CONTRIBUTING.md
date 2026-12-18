# Contributing to Phonebook

Thank you for contributing to `phonebook`, `leakguard`, and `secret-rotator`. Because this toolchain handles credential discovery, stdin injection, and automated rotation, every contribution must preserve strict layering and value-free guarantees.

---

## 1. Strict Three-Layer Dependency Rule

Imports flow strictly upward—never downward or sideways:

```text
secret-rotator (tools/rotator)   ──► may import phonebook and leakguard
phonebook      (tools/phonebook) ──► may import leakguard only
leakguard      (tools/leakguard) ──► stdlib ONLY (zero third-party dependencies)
```

- Never add third-party runtime dependencies to `leakguard`.
- Never duplicate redaction regexes across modules; `leakguard.redact` and `leakguard.credential_shapes` are the single definitions.

---

## 2. Mandatory Value-Free & Placeholder-Awareness Rules

Every pull/merge request is gated by `tools/rotator/tests/test_repo_value_free.py`, which scans all source files and Markdown documentation for credential-shaped strings.

1. **Never place realistic fake tokens in tests or docs:** Do not write 20+ character `sk-...`, `ghp_...`, `glpat-...`, `Bearer ...`, `AKIA...`, JWTs, PEM headers, or URL-embedded `user:secret` authority strings in source or Markdown. Construct synthetic test tokens dynamically in code (for example `"ghp_" + "x" * 24`) when unit-testing detectors, and use `<placeholder>`, `{value}`, or `{{ secret_value }}` in docs.
2. **Placeholder-Aware Regexes (`(?!\{)`):** Any new shape added to `leakguard/credential_shapes.py` that could match a templated manifest field (`value_template` or HTTP `headers`) **must** include a `(?!\{)` guard so legal templates like `postgresql://user:{value}@host/db` and `Bearer {{ secret_value }}` never trigger false incidents.
3. **Metadata-Only Detector Reporting:** New callers, logs, MCP tools, and alerts must call `detect_credential_shape_hits(text)` (`(label, offset, length)`), never `find_credential_shapes(text)`.
4. **Mutation-Test Security Controls:** A security or redaction test that has never been observed to fail when the control is broken is vacuous. Verify fail-closed behavior by temporarily breaking the guard while developing your test.

---

## 3. Extending Backends, Providers, Consumers, and Verifiers

Default backends are **Vaultwarden/Bitwarden (`rbw`)** and **SOPS (`age`)**. Additional secret stores, state interconnects, SaaS providers, consumers, and verifiers should follow clear adapter boundaries:

- **Subprocess Safety:** Always pass `argv` lists (`shell=False`) with explicit timeouts and process-group cleanup. Never pass secret material on command-line flags or environment dumps when `stdin` delivery is supported.
- **Consumer Idempotency & Verification:**
  - Single-value destructive consumers (such as controller passwords) must enforce `vault-before-push` ordering in `schema.py`.
  - Database/file consumers must verify that target rows/keys actually matched (for example SQLite `changes() >= 1` or post-write SHA-256 readback), never relying solely on `exit 0`.
  - Redact all exception strings via `leakguard.redact` / `scrub_text` before persisting state or printing diagnostics.

---

## 4. Local Development & Test Suite

```bash
# Install packages in dependency order into a local virtualenv
python3 -m venv .venv
.venv/bin/pip install -e "tools/leakguard[dev]"
.venv/bin/pip install -e "tools/phonebook[dev,mcp]"
.venv/bin/pip install -e "tools/rotator[dev]"

# Run all unit tests and value-free repository gates
.venv/bin/pytest tools/leakguard/tests tools/phonebook/tests tools/phonebook/test_baseline_parse.py -q
.venv/bin/pytest tools/rotator/tests -q
```

 update `docs/MANIFEST_SCHEMA.md` and `schemas/secrets-manifest.schema.json` whenever `schema.py` fields change.

---

## 5. License & Contribution Terms

By submitting a contribution to this repository, you agree that your contribution is licensed under the **Apache License, Version 2.0** (Section 5 — inbound equals outbound) and include `# SPDX-License-Identifier: Apache-2.0` on new source modules. Redistributions must preserve [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
