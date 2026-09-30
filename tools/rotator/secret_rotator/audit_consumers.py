"""audit_consumers — PAN-421 pre-rotation consumer audit.

Two checks per manifest entry:

1. ssh_env liveness probe — for every ssh_env consumer, SSH to the host
   with BatchMode=yes (no prompt) and confirm `consumer.env_path` exists +
   is readable. .240 dreamfyre is EXPLICITLY skipped (per the never-SSH-
   dreamfyre rule documented in `docs/operations/dreamfyre-access.md`);
   the probe reports it as `skipped:dreamfyre-portainer-only` so the
   operator knows to verify via Portainer env 4.

2. Manifest vs filesystem env-var coverage — grep the repo tree for
   references to each `env_var` named in any consumer; compare against the
   manifest's consumer list. Flag refs that aren't covered (gap class:
   "unmanaged env var") and consumers that don't appear anywhere on disk
   (gap class: "orphan consumer").

The module is consumed by `secret-rotate audit consumers` (CLI subcommand
wired in cli.py). All probes are read-only and return structured findings
suitable for the JSON output mode.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

# Hosts we MUST NEVER SSH (per docs/operations/dreamfyre-access.md).
# Skip + report so the operator goes via Portainer env 4 instead.
NEVER_SSH_HOSTS = frozenset({
    "192.168.0.240",
    "dreamfyre",
    "d8vee@192.168.0.240",
    "d8vee@dreamfyre",
})


@dataclass(frozen=True)
class ProbeResult:
    secret_name: str
    host: str
    env_path: str
    status: str  # "ok" | "missing" | "unreachable" | "skipped:dreamfyre-portainer-only" | "no_ssh_binary"
    detail: str = ""


@dataclass(frozen=True)
class CoverageFinding:
    kind: str  # "unmanaged_env_var" | "orphan_consumer"
    env_var: str
    where: str  # filesystem path with line OR manifest entry name


def is_never_ssh(host: str) -> bool:
    h = (host or "").strip()
    if not h:
        return False
    if h in NEVER_SSH_HOSTS:
        return True
    # match `user@host` form
    if "@" in h and h.split("@", 1)[1] in NEVER_SSH_HOSTS:
        return True
    return False


def probe_ssh_env(
    secret_name: str,
    host: str,
    ssh_key: str | None,
    env_path: str,
    *,
    timeout_sec: int = 6,
    ssh_binary: str | None = None,
) -> ProbeResult:
    """SSH to `host` (skipping dreamfyre) and verify env_path exists.

    Uses `ssh -o BatchMode=yes` so a missing key fails fast instead of
    prompting. Test injection: pass `ssh_binary` to substitute a stub.
    """
    if is_never_ssh(host):
        return ProbeResult(
            secret_name,
            host,
            env_path,
            "skipped:dreamfyre-portainer-only",
            "host is in NEVER_SSH_HOSTS; verify via Portainer env 4 manually",
        )
    binary = ssh_binary or shutil.which("ssh")
    if not binary:
        return ProbeResult(secret_name, host, env_path, "no_ssh_binary",
                           "ssh not installed/on PATH")

    cmd = [
        binary,
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={max(1, timeout_sec - 1)}",
        "-o", "StrictHostKeyChecking=accept-new",
    ]
    if ssh_key:
        cmd.extend(["-i", ssh_key])
    cmd.append(host)
    # `test -r` checks readability; printf gives a stable success token
    cmd.append(f"test -r '{env_path}' && printf OK || printf MISSING")

    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=timeout_sec
        )
    except subprocess.TimeoutExpired:
        return ProbeResult(secret_name, host, env_path, "unreachable",
                           f"ssh timed out after {timeout_sec}s")
    if out.returncode != 0:
        return ProbeResult(
            secret_name, host, env_path, "unreachable",
            f"ssh rc={out.returncode}: {(out.stderr or '').strip()[:200]}",
        )
    token = (out.stdout or "").strip()
    if token == "OK":
        return ProbeResult(secret_name, host, env_path, "ok")
    if token == "MISSING":
        return ProbeResult(secret_name, host, env_path, "missing",
                           "ssh reachable but env_path not readable")
    return ProbeResult(
        secret_name, host, env_path, "unreachable",
        f"unexpected ssh output: {token[:120]}",
    )


def audit_ssh_env_consumers(manifest: dict) -> list[ProbeResult]:
    out: list[ProbeResult] = []
    for s in manifest.get("secrets") or []:
        name = s.get("name", "?")
        for c in s.get("consumers") or []:
            if c.get("kind") != "ssh_env":
                continue
            host = c.get("host", "")
            env_path = c.get("env_path", "")
            ssh_key = c.get("ssh_key")
            out.append(probe_ssh_env(name, host, ssh_key, env_path))
    return out


# --- coverage check -----------------------------------------------------

_ENV_REF_RE = re.compile(r"\b([A-Z][A-Z0-9_]{2,})\b")


def _manifest_env_vars(manifest: dict) -> dict[str, list[str]]:
    """Map env_var -> list of (secret_name, kind) it appears in."""
    refs: dict[str, list[str]] = {}
    for s in manifest.get("secrets") or []:
        name = s.get("name", "?")
        for c in s.get("consumers") or []:
            ev = c.get("env_var")
            if ev:
                refs.setdefault(ev, []).append(f"{name}:{c.get('kind')}")
    return refs


_EXCLUDE_PATH_PARTS = frozenset({
    "tests", "test", "__pycache__", ".git", ".venv", "venv", "node_modules",
    "docs",  # markdown doc strings — heavy placeholder noise
    "examples", "example",
})


def _grep_env_refs(
    root: Path,
    *,
    include_exts: tuple[str, ...] = (".env", ".yml", ".yaml", ".py", ".sh", ".tf"),
    exclude_suffixes: tuple[str, ...] = (".example", ".sample", ".tmpl", ".tpl"),
    candidate_names: Iterable[str] | None = None,
) -> dict[str, list[str]]:
    """Walk `root`, return {env_var: [path:line, ...]} for screaming-snake hits.

    Excludes test/doc/example trees so reverse-coverage finds REAL refs
    in production source, not placeholder names in documentation.
    """
    hits: dict[str, list[str]] = {}
    wanted = set(candidate_names or [])
    for path in root.rglob("*"):
        if path.is_dir():
            continue
        if path.suffix not in include_exts:
            continue
        if any(part in _EXCLUDE_PATH_PARTS for part in path.parts):
            continue
        if any(str(path).endswith(s) for s in exclude_suffixes):
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in _ENV_REF_RE.finditer(line):
                var = m.group(1)
                if wanted and var not in wanted:
                    continue
                hits.setdefault(var, []).append(f"{path}:{lineno}")
    return hits


# --- reverse coverage (PAN-421 follow-up) ------------------------------

# Allowlist of env-var-shaped tokens that are NOT secrets — covers shell
# built-ins, CI/runner injected vars, language/runtime knobs, common
# infrastructure tunables. A hit on any of these means the env-var
# detector should NOT flag it as a "missing manifest entry".
COVERAGE_ALLOWLIST = frozenset({
    # POSIX / shell
    "PATH", "HOME", "USER", "SHELL", "PWD", "OLDPWD", "LANG", "LC_ALL",
    "LC_CTYPE", "TERM", "TMPDIR", "EDITOR", "VISUAL", "PAGER", "MANPATH",
    "DISPLAY", "XAUTHORITY", "SSH_AUTH_SOCK", "SSH_AGENT_PID", "LOGNAME",
    "HOSTNAME", "MAIL", "TZ", "UID", "GID",
    # macOS
    "OSTYPE", "MACHTYPE", "CPUTYPE", "VENDOR", "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION", "TERM_SESSION_ID",
    # CI generic
    "CI", "CONTINUOUS_INTEGRATION", "DEBIAN_FRONTEND",
    # GitLab CI / GitLab Runner
    "CI_COMMIT_BRANCH", "CI_COMMIT_REF_NAME", "CI_COMMIT_SHA",
    "CI_COMMIT_SHORT_SHA", "CI_COMMIT_TAG", "CI_PIPELINE_ID",
    "CI_PIPELINE_IID", "CI_PIPELINE_SOURCE", "CI_PIPELINE_URL",
    "CI_PROJECT_ID", "CI_PROJECT_NAME", "CI_PROJECT_NAMESPACE",
    "CI_PROJECT_PATH", "CI_PROJECT_URL", "CI_JOB_ID", "CI_JOB_NAME",
    "CI_JOB_STAGE", "CI_JOB_URL", "CI_JOB_TOKEN", "CI_RUNNER_ID",
    "CI_RUNNER_TAGS", "CI_REGISTRY", "CI_REGISTRY_IMAGE",
    "CI_REGISTRY_USER", "CI_SERVER_URL", "CI_API_V4_URL",
    "CI_DEFAULT_BRANCH", "CI_MERGE_REQUEST_IID", "CI_MERGE_REQUEST_TITLE",
    "GITLAB_CI", "GITLAB_USER_LOGIN", "GITLAB_USER_EMAIL", "GITLAB_USER_ID",
    "RUNNER_TEMP_PROJECT_DIR", "DEPLOY_VIA_CI",
    # Build / runtime
    "PYTHONPATH", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE",
    "VIRTUAL_ENV", "NODE_ENV", "NODE_OPTIONS", "NPM_CONFIG_PREFIX",
    "GOPATH", "GOROOT", "GOMODCACHE", "GOCACHE", "RUSTUP_HOME", "CARGO_HOME",
    "JAVA_HOME", "RUBYOPT", "BUNDLE_PATH", "DENO_DIR", "PIP_INDEX_URL",
    "UV_INDEX_URL", "POETRY_VIRTUALENVS_IN_PROJECT",
    # Docker / containers
    "DOCKER_HOST", "DOCKER_BUILDKIT", "DOCKER_CONFIG", "BUILDKIT_PROGRESS",
    "COMPOSE_PROJECT_NAME", "COMPOSE_FILE", "COMPOSE_PROFILES",
    # PAN-internal app-level knobs (non-secret)
    "ENVIRONMENT", "RUN_MODE", "LOG_LEVEL", "DEBUG", "VERBOSE",
    "ROTATOR_MODE", "ROTATOR_BIN", "ROTATOR_REPO", "ROTATOR_LOGDIR",
    "ROTATOR_CACHE", "ROTATOR_CADENCE_HOUR", "ROTATOR_LEAK_BUFFER",
    "ROTATOR_TG_NOTIFIER", "ROTATOR_NO_VW", "ROTATOR_NO_AUTOCOMMIT",
    "ROTATOR_SKIP_PI5_SYNC", "ROTATOR_PI5_SSH_KEY", "ROTATOR_TIMEOUT_S",
    "ROTATOR_HTTP_URL", "ROTATOR_BRIDGE_TIMEOUT_S",
    "ROTATOR_BRIDGE_ALLOW_ROTATE", "ROTATOR_BRIDGE_TEST_MODE",
    "ROTATOR_SIGN_COMMITS", "SOPS_AGE_KEY_FILE", "SSL_CERT_FILE",
    "GITLAB_BASE_URL", "GITLAB_HOST", "N8N_API_BASE", "ANTHROPIC_API_BASE",
    "OPENAI_API_BASE", "CADENCE_STAMP", "CADENCE_HOUR",
    # Generic placeholder shapes seen in templates / examples
    "CHANGE_ME", "TBD", "PLACEHOLDER", "SET_ME", "VALUE", "KEY", "NAME",
    "EOF", "JSON", "YAML", "XML", "HTTP", "HTTPS", "URL", "URI", "UUID",
    "TRUE", "FALSE", "NULL", "NONE", "ON", "OFF", "YES", "NO",
    # macOS PATH defaults
    "USR_BIN", "USR_LOCAL_BIN", "USR_LOCAL_SBIN",
    # leak-detect label names referenced in hook code (not env vars)
    "GITLAB_PAT", "GITLAB_RUNNER_TOKEN", "GITHUB_PAT", "GITHUB_SERVER_TOKEN",
    "OPENAI_OR_ANTHROPIC_KEY", "SLACK_TOKEN", "AWS_ACCESS_KEY_ID",
    "AGE_PRIVATE_KEY", "SSH_PRIVATE_KEY_BLOCK", "URL_HEX40_TOKEN",
    "CF_API_TOKEN", "GOOGLE_API_KEY", "BWS_ACCESS_TOKEN",
    "PG_URL_WITH_CREDS", "URL_EMBEDDED_HEX40", "ENV_SECRET_ASSIGNMENT",
    "ENV_SECRET",
    # GitLab CI variable names (Project Settings → CI/CD vars, not local env)
    "SSH_PRIVATE_KEY", "ATLAS_KNOWN_HOSTS", "ATLAS_DEPLOY_USER",
    # Homepage dashboard env-var-name templates (var holds a value, not a secret)
    "HOMEPAGE_VAR_PORTAINER_KEY", "HOMEPAGE_VAR_PORTAINER_KEY_241",
    "HOMEPAGE_VAR_HOMEASSISTANT_KEY",
    # Test / canary
    "ROTATOR_TEST_TOKEN", "TEST_API_KEY", "USE_DB_AUTHENTICATION",
    # Reserved schema/admin-key labels — not real env vars
    "CLOUDFLARE_ADMIN_KEY", "RENDER_ADMIN_KEY", "GITLAB_ADMIN_TOKEN",
    "ANTHROPIC_ADMIN_KEY", "RENDER_API_KEY",
})


_NEGATIVE_SUFFIXES = (
    "_PATH", "_PATHS", "_DIR", "_FILE", "_FILES", "_PATTERN", "_PATTERNS",
    "_RE", "_REGEX", "_NAME", "_NAMES", "_BLOCK", "_LABEL", "_LABELS",
    "_KEYS",  # KEYS plural usually = a list of keys, not a secret
    "_MODE", "_PROVIDED", "_LAUNCHD", "_SOCK", "_TIMEOUT_S", "_TTL_S",
    "_SECONDS",
)


def _is_likely_env_secret(var: str) -> bool:
    """Heuristic: the var name suggests a secret-bearing env var.

    Excludes:
      - explicit allowlist
      - dotted forms (ini/yaml keys, not env vars)
      - single-token names (`JWT`, `PAT`, `PASSWORD`)
      - very short names (< 8 chars)
      - filesystem-path / pattern / regex / label-name suffixes
    """
    if var in COVERAGE_ALLOWLIST:
        return False
    if "." in var:
        return False
    if "_" not in var:
        return False
    if len(var) < 8:
        return False
    if any(var.endswith(s) for s in _NEGATIVE_SUFFIXES):
        return False
    suffixes = (
        "TOKEN", "SECRET", "KEY", "PASSWORD", "PASSWD", "PASS", "PAT",
        "API_KEY", "ACCESS_KEY", "PRIVATE_KEY", "CREDENTIAL",
        "WEBHOOK", "JWT", "BEARER", "AUTH",
    )
    return any(s in var for s in suffixes)


def audit_unmanaged_env_vars(
    manifest: dict,
    repo_root: Path,
    *,
    extra_allowlist: Optional[Iterable[str]] = None,
) -> list[CoverageFinding]:
    """Find secret-shaped env vars referenced in code that have NO
    consumer entry in the manifest. (Reverse of orphan_consumer.)

    Filters via COVERAGE_ALLOWLIST + suffix heuristic so build-system /
    runtime / shell vars don't spam the report. extra_allowlist is an
    operator-provided augmentation read from
    `docs/security/env-coverage-allowlist.txt` by the CLI.
    """
    manifest_refs = _manifest_env_vars(manifest)
    allow = set(extra_allowlist or ()) | COVERAGE_ALLOWLIST
    hits = _grep_env_refs(repo_root)  # all hits, not filtered to manifest
    findings: list[CoverageFinding] = []
    for var, locations in hits.items():
        if var in manifest_refs:
            continue
        if var in allow:
            continue
        if not _is_likely_env_secret(var):
            continue
        # report first 3 locations (avoid spam on widely-used vars)
        where = "; ".join(locations[:3])
        findings.append(CoverageFinding(
            kind="unmanaged_env_var",
            env_var=var,
            where=where,
        ))
    return findings


def audit_coverage(
    manifest: dict,
    repo_root: Path,
    *,
    extra_allowlist: Optional[Iterable[str]] = None,
) -> list[CoverageFinding]:
    """Both directions: orphan consumers (manifest says X but no on-disk
    ref) + unmanaged env vars (code says X but no manifest entry).
    """
    findings: list[CoverageFinding] = []
    manifest_refs = _manifest_env_vars(manifest)
    if manifest_refs:
        # Dotted env_var names (e.g. `anthropic.api_key`) are config-path
        # style strings used directly as YAML keys — the screaming-snake
        # grep regex won't find them, so reporting them as orphans is a
        # false positive class. Skip dotted entries from the orphan check.
        screaming_refs = {v: owners for v, owners in manifest_refs.items() if "." not in v}
        grep_hits = _grep_env_refs(repo_root, candidate_names=screaming_refs.keys())
        for var, owners in screaming_refs.items():
            if var not in grep_hits:
                for owner in owners:
                    findings.append(CoverageFinding(
                        kind="orphan_consumer",
                        env_var=var,
                        where=owner,
                    ))
    findings.extend(audit_unmanaged_env_vars(manifest, repo_root, extra_allowlist=extra_allowlist))
    return findings
