"""PAN-1090 F3 shim template tests — generated via scripts/install-phonebook.sh
(PHONEBOOK_SHIM_ONLY=1, no pip, no network) into a temp bin dir.

Fixtures reconstruct the failure topology that produced the observed breakage:
a main checkout whose vendored tools are source-stripped (no phonebook/cli.py),
a linked worktree carrying an older committed snapshot (stale manifest/doc/code),
and a standalone source checkout at $HOME/phonebook/tools. All secret names in
fixtures are demo names; the shim and CLI under test never touch values."""
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]  # .../ (phonebook repo root)
REPO_TOOLS = Path(__file__).resolve().parents[2]  # .../tools

COPY_IGNORE = shutil.ignore_patterns("__pycache__", ".pytest_cache", "build",
                                     "*.egg-info", "tests", "test_*", "*.pyc")

MANIFEST_V1 = textwrap.dedent("""
    schema_version: 1
    secrets:
      - name: demo-rbw-key
        provider: {kind: manual}
        locations:
          - {host: mac, format: rbw, role: source_of_truth, vault_item: demo-rbw-key}
      - name: demo-n8n-key
        provider: {kind: manual}
        consumers:
          - {kind: n8n_credential, n8n_credential_id: demo-n8n-id}
    """).strip() + "\n"
MANIFEST_V2 = MANIFEST_V1.replace("demo-n8n-id", "demo-n8n-id-v2")
MANIFEST_DIRTY = MANIFEST_V1.replace("demo-n8n-id", "demo-n8n-id-dirty")


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(cwd), *args],
                          capture_output=True, text=True, check=True)


def _build_fake_infra(tmp_path: Path, *, stale: bool = True, dirty: bool = False,
                      standalone: bool = True) -> tuple[Path, Path, Path]:
    """Returns (fake_home, main_repo, worktree). Mirrors the real topology:
    stripped main checkout, full-source worktree snapshot, standalone repo."""
    home = tmp_path / "home"
    main = home / "infra-manager"
    (main / "docs/security").mkdir(parents=True)
    (main / "tools/phonebook/__pycache__").mkdir(parents=True)  # stripped: no .py files
    (main / "tools/phonebook/__pycache__/cli.cpython-314.pyc").write_bytes(b"\x00fake")
    (main / "secrets-manifest.yaml").write_text(MANIFEST_V1)
    (main / "docs/security/PHONEBOOK.md").write_text("# PHONEBOOK v1\n")
    _git(main, "init", "-q", "-b", "feat/fixture")
    _git(main, "config", "user.email", "fixture@example.com")
    _git(main, "config", "user.name", "fixture")
    _git(main, "add", "-A")
    _git(main, "commit", "-qm", "v1 (manifest+doc only, vendored tools stripped)")

    if standalone:
        st = home / "phonebook" / "tools"
        st.mkdir(parents=True)
        shutil.copytree(REPO_TOOLS / "phonebook", st / "phonebook", ignore=COPY_IGNORE)
        shutil.copytree(REPO_TOOLS / "leakguard", st / "leakguard", ignore=COPY_IGNORE)

    wt = home / "wt-fix"
    _git(main, "worktree", "add", "-q", "-b", "feat/wt-fixture", str(wt))
    # worktree carries a committed full-source vendor snapshot (old style);
    # dirs_exist_ok because the v1 commit's stripped leftovers are checked out
    shutil.copytree(REPO_TOOLS / "phonebook", wt / "tools" / "phonebook", ignore=COPY_IGNORE, dirs_exist_ok=True)
    shutil.copytree(REPO_TOOLS / "leakguard", wt / "tools" / "leakguard", ignore=COPY_IGNORE, dirs_exist_ok=True)
    _git(wt, "add", "-A")
    _git(wt, "commit", "-qm", "vendor snapshot (pre-strip layout)")

    if stale:  # main advances after the worktree snapshot
        (main / "secrets-manifest.yaml").write_text(MANIFEST_V2)
        (main / "docs/security/PHONEBOOK.md").write_text("# PHONEBOOK v2\n")
        _git(main, "add", "-A")
        _git(main, "commit", "-qm", "v2 (manifest/doc regen on main)")
    if dirty:
        (wt / "secrets-manifest.yaml").write_text(MANIFEST_DIRTY)
    return home, main, wt


def _generate_shim(tmp_path: Path, home: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["PHONEBOOK_BIN_DIR"] = str(bin_dir)
    env["PHONEBOOK_SHIM_ONLY"] = "1"
    r = subprocess.run(["bash", str(REPO_ROOT / "scripts" / "install-phonebook.sh")],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "shim written" in r.stdout
    return bin_dir / "phonebook"


def _run_shim(shim: Path, home: Path, cwd: Path, *args: str,
              extra_env: dict | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["PATH"] = f"{Path(sys.executable).parent}{os.pathsep}{env.get('PATH', '')}"
    env.pop("PYTHONPATH", None)  # the shim builds its own PYTHONPATH — test that, not ours
    env["XDG_DATA_HOME"] = str(shim.parent.parent / "xdg-data")  # hermetic venv discovery
    for var in ("PHONEBOOK_MANIFEST", "PHONEBOOK_DOC", "PHONEBOOK_TOOLS",
                "PHONEBOOK_RESOLVE_LAYER", "PHONEBOOK_RESOLVE_TOOLS_SOURCE",
                "PHONEBOOK_RESOLVED_TOOLS"):
        env.pop(var, None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(["bash", str(shim), *args], capture_output=True, text=True,
                          env=env, cwd=str(cwd), timeout=120)


def test_stale_worktree_warns_and_runs_standalone_code(tmp_path):
    home, main, wt = _build_fake_infra(tmp_path, stale=True)
    shim = _generate_shim(tmp_path, home)
    r = _run_shim(shim, home, wt, "doctor")
    assert r.returncode == 0, r.stderr
    err = r.stderr
    # staleness warning (1b): blob comparison + last-sync date + pin hint
    assert "[phonebook] STALE: worktree secrets-manifest.yaml is behind main (1 commit(s), last sync" in err
    assert f"set PHONEBOOK_MANIFEST={main}/secrets-manifest.yaml to pin canonical" in err
    assert "docs/security/PHONEBOOK.md is behind main" in err
    # stale worktree code → standalone copy runs (so `doctor` exists at all)
    assert "worktree phonebook code is stale vs main; running the" in err
    out = r.stdout
    assert "layer: worktree (shim provenance)" in out
    assert "source: standalone-fallback" in out
    assert "cli.py found: yes" in out
    assert "BEHIND main by 1 commit(s)" in out
    # value-free end to end
    assert "Traceback" not in err and "Traceback" not in out


def test_stale_worktree_use_still_works(tmp_path):
    """The observed failure was `use` dying with No module named phonebook.cli
    from inside infra-manager; from a worktree the shim must keep working."""
    home, main, wt = _build_fake_infra(tmp_path, stale=True)
    shim = _generate_shim(tmp_path, home)
    r = _run_shim(shim, home, wt, "list")
    assert r.returncode == 0, r.stderr
    assert "demo-rbw-key" in r.stdout


def test_stripped_main_checkout_falls_back_to_standalone(tmp_path):
    """Layer-3 canonical tools are vendor-stripped → stderr notice + fallback;
    exit code unchanged (this exact case failed loudly before the fix)."""
    home, main, wt = _build_fake_infra(tmp_path, stale=False, standalone=True)
    shim = _generate_shim(tmp_path, home)
    r = _run_shim(shim, home, main, "list")
    assert r.returncode == 0, r.stderr
    assert "[phonebook] resolved tools are source-stripped; falling back to" in r.stderr
    assert str(home / "phonebook" / "tools") in r.stderr
    assert "demo-rbw-key" in r.stdout
    # layer stays canonical; the fallback is reported per-field
    r = _run_shim(shim, home, main, "doctor")
    assert r.returncode == 0, r.stderr
    assert "layer: canonical (shim provenance)" in r.stdout
    assert "source: standalone-fallback" in r.stdout
    assert "current (0 behind" in r.stdout  # main checkout IS canonical → fresh


def test_missing_standalone_fallback_fails_loud(tmp_path):
    """No standalone checkout → no fallback, no notice; python fails loud with
    the module error (preserved pre-fix behavior, now with an honest cause)."""
    home, main, wt = _build_fake_infra(tmp_path, stale=False, standalone=False)
    shim = _generate_shim(tmp_path, home)
    r = _run_shim(shim, home, main, "list")
    assert r.returncode != 0
    assert "falling back" not in r.stderr
    assert "No module named" in r.stderr


def test_env_override_pins_canonical_and_skips_worktree(tmp_path):
    home, main, wt = _build_fake_infra(tmp_path, stale=True)
    shim = _generate_shim(tmp_path, home)
    r = _run_shim(shim, home, wt, "doctor",
                  extra_env={"PHONEBOOK_MANIFEST": str(main / "secrets-manifest.yaml"),
                             "PHONEBOOK_DOC": str(main / "docs/security/PHONEBOOK.md")})
    assert r.returncode == 0, r.stderr
    # worktree staleness warnings must NOT fire for the pinned fields
    assert "STALE: worktree secrets-manifest.yaml" not in r.stderr
    assert "STALE: worktree docs/security/PHONEBOOK.md" not in r.stderr
    out = r.stdout
    assert "layer: env-override (shim provenance)" in out
    assert out.count("env override: yes") == 2
    assert "current (0 behind" in out  # pinned canonical copy is current


def test_unrelated_repo_cwd_never_resolves_worktree(tmp_path):
    """An unrelated repo that merely shares the filenames must not win."""
    home, main, wt = _build_fake_infra(tmp_path, stale=True)
    other = home / "other-repo"
    other.mkdir()
    (other / "secrets-manifest.yaml").write_text(MANIFEST_V1)
    (other / "tools/phonebook").mkdir(parents=True)
    (other / "tools/phonebook/cli.py").write_text("# decoy\n")
    _git(other, "init", "-q", "-b", "feat/fixture")
    _git(other, "config", "user.email", "fixture@example.com")
    _git(other, "config", "user.name", "fixture")
    _git(other, "add", "-A")
    _git(other, "commit", "-qm", "decoy")
    shim = _generate_shim(tmp_path, home)
    r = _run_shim(shim, home, other, "doctor")
    assert r.returncode == 0, r.stderr
    assert "STALE" not in r.stderr  # decoy is not the same repo → no resolution
    assert "layer: canonical (shim provenance)" in r.stdout


def test_dirty_worktree_manifest_warns_without_failing(tmp_path):
    home, main, wt = _build_fake_infra(tmp_path, stale=False, dirty=True)
    shim = _generate_shim(tmp_path, home)
    r = _run_shim(shim, home, wt, "doctor")
    assert r.returncode == 0, r.stderr
    assert "worktree secrets-manifest.yaml has uncommitted changes (differs from its own HEAD)" in r.stderr
    assert "STALE: worktree secrets-manifest.yaml is behind main" not in r.stderr


def test_shim_only_mode_does_not_touch_venv(tmp_path):
    home, main, wt = _build_fake_infra(tmp_path, stale=False)
    xdg = tmp_path / "xdg-data"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["PHONEBOOK_BIN_DIR"] = str(bin_dir)
    env["PHONEBOOK_SHIM_ONLY"] = "1"
    env["XDG_DATA_HOME"] = str(xdg)
    r = subprocess.run(["bash", str(REPO_ROOT / "scripts" / "install-phonebook.sh")],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "shim refreshed" in r.stdout
    assert not (xdg / "phonebook" / "venv").exists()  # no venv, no pip, no network
