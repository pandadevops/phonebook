# Security Policy & Threat Model

`phonebook`, `leakguard`, and `secret-rotator` are built around a single load-bearing rule: **zero secret value exposure across AI-agent, log, manifest, state, and audit boundaries.**

---

## Security Invariants

1. **Value-Free Manifests & Derived Views:** `secrets-manifest.yaml` and rendered `PHONEBOOK.md` hold only metadata (names, cadences, locations, consumer targets, templated placeholders like `{value}` or `{{ secret_value }}`). Continuous repository gates (`test_repo_value_free.py` and `leakguard.credential_shapes`) scan every source file and Markdown document to fail closed if credential-shaped literals appear.
2. **No Value-Returning Commands or MCP Tools:**
   - `phonebook` enforces an explicit verb allowlist (`find`, `where`, `list`, `coverage`, `doctor`, `use`) and refuses value-dumping verbs (`get`, `show`, `cat`, `print`, `export`, `dump`, `fetch`, `read`).
   - `phonebook-mcp` drops value-bearing manifest fields on load, isolates child `stdout`/`stderr` away from the stdio JSON-RPC stream, enforces a process-group wall-clock timeout, and scrubs every response and exception through `leakguard.redact()`.
3. **Argv-Safe Stdin Injection:** `phonebook use <key> -- <program> [args...]` executes `argv` arrays directly (`shell=False`) and pipes secret material over `stdin` so values never appear in `ps` process listings, shell history, or transcript command strings.
4. **Trace & Staleness Refusal:** Execution fails closed when shell tracing is active (`SHELLOPTS=xtrace` or non-default `PS4`, `exit 6`) or when `PHONEBOOK.md` is older than `secrets-manifest.yaml` during `use` (`exit 7`).
5. **Fail-Closed Supervised Rotation:**
   - Vault/durable source-of-truth consumers (`vw_entry`, `sops`) must execute before single-valued live-device consumers (`vault-before-push`), preventing half-rotation lockouts.
   - `secret-rotate mint` fails closed (`exit 5`) if vault presence cannot be verified (`unknown` never becomes `absent`).
   - Old provider credentials are revoked only after downstream consumer writes and configured verifiers succeed.
   - Persisted rotation state (`.state/<name>.json`) and error messages pass through redaction boundaries before touching disk or terminal output.

---

## Threat Boundaries & Non-Goals

Understanding what `phonebook` **does not** protect against is essential for safe deployment:

- **Malicious or Echoing Consumer Binaries:** Under CLI `phonebook use`, the spawned child process receives the secret on `stdin` and inherits the caller's `stdout`/`stderr`. If a caller deliberately invokes a command that prints `stdin` (such as `cat`), the child process can emit the secret. Pair `phonebook` with PreToolUse/PostToolUse hooks (`leakguard`) in autonomous agent harnesses to block raw echo commands and scrub tool outputs.
- **Compromised Local User / Unlocked Vault Agent:** `phonebook` delegates secret storage at rest to your configured backend (Vaultwarden/Bitwarden via `rbw`, `sops` + `age`, or external plugins). Any local process running under the same OS UID while the vault agent or `age` key is unlocked has the same OS-level privileges as the user. Use least-privilege host keys (`sops` + host-scoped `age` recipients) on unattended servers rather than leaving a full personal password vault unlocked indefinitely.
- **Heuristic Pattern Detection Limits:** `leakguard` regex patterns are precision-tuned heuristics, not mathematical proof of secret absence or authenticity. Custom unprefixed low-entropy passwords may not match generic shape detectors.
- **Compliance Disclaimer:** Rotation logs, access matrices (`secret-rotate audit matrix`), and value-free shape checks support operational audit evidence collection; they do not by themselves constitute SOC 2 certification.

---

## Reporting a Vulnerability

Please **do not** open public issues containing live exploit details, unredacted logs, or real credential shapes.

When reporting a security defect (such as a redaction bypass, shell-injection vector, state-file value leak, or fail-open provider/consumer path):
1. Provide a minimal reproduction using **synthetic non-secret canary strings** only.
2. Identify the affected package (`leakguard`, `phonebook`, or `secret-rotator`), command/tool surface, and expected fail-closed behavior.
3. Submit via private security advisory on the canonical repository host (GitHub Security Advisories / GitLab confidential issue).

Target response window: initial triage within **72 hours**, fix + regression test prioritized ahead of feature work.
