"""`phonebook doctor` — value-free health report tests.

Fixtures build throwaway git repos (main checkout + linked worktree) with
demo secret NAMES only; no values, no network, no secret reader is ever
invoked. Asserts cover: resolution-layer provenance, git freshness vs the
main worktree (blob comparison + dirty flag), SoT GAP derivation, and the
secret-rotate import probe (ok/broken, never a traceback)."""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

REPO_TOOLS = Path(__file__).resolve().parents[2]  # .../tools

MANIFEST_V1 = textwrap.dedent("""
    schema_version: 1
    secrets:
      - name: demo-rbw-key
        provider: {kind: manual}
        locations:
          - {host: mac, format: rbw, role: source_of_truth, vault_item: demo-rbw-key}
      - name: demo-vw-key
        provider: {kind: manual}
        consumers:
          - {kind: vw_entry, vw_item_name: demo-vw-item}
      - name: demo-sops-key
        provider: {kind: manual}
        consumers:
          - {kind: sops, sops_path: /tmp/demo-fixture.sops, sops_field: demo_field}
      - name: demo-n8n-key
        provider: {kind: manual}
        consumers:
          - {kind: n8n_credential, n8n_credential_id: demo-n8n-id}
    """).strip() + "\n"

DEMO_DOC = "# PHONEBOOK demo doc\n"


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(cwd), *args],
                          capture_output=True, text=True, check=True)


def _git_repo(path: Path, manifest: str, doc: str) -> Path:
    (path / "docs/security").mkdir(parents=True)
    (path / "secrets-manifest.yaml").write_text(manifest)
    (path / "docs/security/PHONEBOOK.md").write_text(doc)
    # branch name "feat/fixture": the fleet safety hook blocks commits on
    # "main" and unprefixed branches even in throwaway fixture repos; the
    # code under test is branch-name-agnostic (HEAD blobs + worktree lists).
    _git(path, "init", "-q", "-b", "feat/fixture")
    _git(path, "config", "user.email", "fixture@example.com")
    _git(path, "config", "user.name", "fixture")
    _git(path, "add", "-A")
    _git(path, "commit", "-qm", "fixture v1")
    return path


def _base_env(tmp_path: Path) -> dict:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_TOOLS)  # hermetic: phonebook resolves from this checkout
    # Hermetic venv discovery + no ambient PHONEBOOK_* overrides or provenance.
    env["XDG_DATA_HOME"] = str(tmp_path / "xdg-data")
    for var in ("PHONEBOOK_MANIFEST", "PHONEBOOK_DOC", "PHONEBOOK_TOOLS",
                "PHONEBOOK_RESOLVE_LAYER", "PHONEBOOK_RESOLVE_TOOLS_SOURCE",
                "PHONEBOOK_RESOLVED_TOOLS", "PHONEBOOK_RESOLVED_MANIFEST",
                "PHONEBOOK_RESOLVED_DOC"):
        env.pop(var, None)
    return env


def _run_doctor(manifest: Path, doc: Path, tmp_path: Path, extra_env: dict | None = None) -> subprocess.CompletedProcess:
    env = _base_env(tmp_path)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(doc), "doctor"],
        capture_output=True, text=True, env=env, timeout=60)


def test_doctor_current_repo_zero_behind_and_gap_count(tmp_path):
    repo = _git_repo(tmp_path / "repo", MANIFEST_V1, DEMO_DOC)
    r = _run_doctor(repo / "secrets-manifest.yaml", repo / "docs/security/PHONEBOOK.md", tmp_path)
    assert r.returncode == 0, r.stderr
    out = r.stdout
    # freshness: resolved checkout IS the main worktree → current
    assert "current (0 behind" in out
    assert "dirty: no" in out
    # SoT GAP derivation: demo-n8n-key has neither rbw/vw_entry nor sops
    assert "entries: 4" in out
    assert "GAP: 1" in out
    assert "gap: demo-n8n-key" in out
    assert "gap: demo-rbw-key" not in out
    # direct invocation → no shim provenance, honest layer report
    assert "layer: unknown (direct invocation" in out
    # value-free: no traceback, no secret material anywhere
    assert "Traceback" not in out
    assert "Traceback" not in r.stderr


def test_doctor_reports_stale_worktree_behind_count(tmp_path):
    repo = _git_repo(tmp_path / "repo", MANIFEST_V1, DEMO_DOC)
    wt = tmp_path / "wt-stale"
    _git(repo, "worktree", "add", "-q", "-b", "wt-branch", str(wt))
    # advance main after the worktree snapshot → worktree copy is behind
    (repo / "secrets-manifest.yaml").write_text(
        MANIFEST_V1.replace("demo-n8n-id", "demo-n8n-id-v2"))
    (repo / "docs/security/PHONEBOOK.md").write_text("# PHONEBOOK v2\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "fixture v2")
    r = _run_doctor(wt / "secrets-manifest.yaml", wt / "docs/security/PHONEBOOK.md", tmp_path)
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert "BEHIND main by 1 commit(s)" in out
    assert "worktree" in out and "vs main" in out
    # doc is stale too (v2 on main), manifest reported per-file
    assert "docs/security/PHONEBOOK.md ->" in out
    # pin hint names the canonical copies
    assert f"hint: set PHONEBOOK_MANIFEST={repo / 'secrets-manifest.yaml'}" in out


def test_doctor_flags_uncommitted_changes_as_dirty(tmp_path):
    repo = _git_repo(tmp_path / "repo", MANIFEST_V1, DEMO_DOC)
    # uncommitted edit: file now differs from its own HEAD blob
    (repo / "secrets-manifest.yaml").write_text(
        MANIFEST_V1.replace("demo-n8n-id", "demo-n8n-id-dirty"))
    r = _run_doctor(repo / "secrets-manifest.yaml", repo / "docs/security/PHONEBOOK.md", tmp_path)
    assert r.returncode == 0, r.stderr
    assert "dirty: YES (differs from its own HEAD)" in r.stdout
    # still current vs main (it IS the main checkout) — dirty is the only flag
    assert "current (0 behind" in r.stdout


def test_doctor_reports_shim_provenance_layer(tmp_path):
    repo = _git_repo(tmp_path / "repo", MANIFEST_V1, DEMO_DOC)
    r = _run_doctor(repo / "secrets-manifest.yaml", repo / "docs/security/PHONEBOOK.md",
                    tmp_path,
                    extra_env={"PHONEBOOK_RESOLVE_LAYER": "worktree",
                               "PHONEBOOK_RESOLVE_TOOLS_SOURCE": "standalone-fallback",
                               "PHONEBOOK_RESOLVED_TOOLS": str(tmp_path / "no-such-tools")})
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert "layer: worktree (shim provenance)" in out
    assert "source: standalone-fallback" in out
    assert "cli.py found: NO" in out  # provenance path intentionally nonexistent


def test_doctor_reports_env_overrides(tmp_path):
    repo = _git_repo(tmp_path / "repo", MANIFEST_V1, DEMO_DOC)
    r = _run_doctor(repo / "secrets-manifest.yaml", repo / "docs/security/PHONEBOOK.md",
                    tmp_path,
                    extra_env={"PHONEBOOK_MANIFEST": str(repo / "secrets-manifest.yaml"),
                               "PHONEBOOK_DOC": str(repo / "docs/security/PHONEBOOK.md")})
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert out.count("env override: yes") == 2


def test_doctor_toolchain_import_probe(tmp_path):
    repo = _git_repo(tmp_path / "repo", MANIFEST_V1, DEMO_DOC)
    # fake tools root with a minimal importable secret_rotator.cli
    fake_tools = tmp_path / "fake-tools"
    pkg = fake_tools / "rotator" / "secret_rotator"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "cli.py").write_text("OK = True\n")
    r = _run_doctor(repo / "secrets-manifest.yaml", repo / "docs/security/PHONEBOOK.md",
                    tmp_path, extra_env={"PHONEBOOK_RESOLVED_TOOLS": str(fake_tools)})
    assert r.returncode == 0, r.stderr
    assert "secret-rotate import: ok" in r.stdout
    # broken case: nothing importable → broken, exception type only, no traceback
    empty = tmp_path / "empty-tools"
    empty.mkdir()
    r = _run_doctor(repo / "secrets-manifest.yaml", repo / "docs/security/PHONEBOOK.md",
                    tmp_path, extra_env={"PHONEBOOK_RESOLVED_TOOLS": str(empty)})
    assert r.returncode == 0, r.stderr
    assert "secret-rotate import: broken" in r.stdout
    assert "Traceback" not in r.stdout


def test_doctor_tolerates_missing_paths(tmp_path):
    r = _run_doctor(tmp_path / "nope.yaml", tmp_path / "nope.md", tmp_path)
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert "MISSING (file absent)" in out
    assert "manifest unreadable" in out


def test_doctor_accepts_gcp_secret_manager_sot(tmp_path):
    manifest = """schema_version: 2
secrets:
  - name: cloud-run-poc-secret
    locations:
      - host: gcp
        format: gcp_secret_manager
        role: source_of_truth
        path: projects/example/secrets/cloud-run-poc-secret
"""
    repo = _git_repo(tmp_path / "repo", manifest, DEMO_DOC)
    r = _run_doctor(
        repo / "secrets-manifest.yaml",
        repo / "docs/security/PHONEBOOK.md",
        tmp_path,
        extra_env={"PHONEBOOK_LOCAL_HOST": "mac"},
    )
    assert r.returncode == 0, r.stderr
    assert "entries: 1  derivable SoT: 1  GAP: 0" in r.stdout
