import os
import subprocess
import sys
from pathlib import Path

from phonebook.cli import build_parser


def test_defaults_use_xdg_config_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.delenv("PHONEBOOK_MANIFEST", raising=False)
    monkeypatch.delenv("PHONEBOOK_DOC", raising=False)

    args = build_parser().parse_args(["list"])

    assert args.manifest == tmp_path / "config/phonebook/secrets-manifest.yaml"
    assert args.phonebook == tmp_path / "config/phonebook/PHONEBOOK.md"


def test_explicit_config_env_overrides_xdg(monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", "/xdg/config")
    monkeypatch.setenv("PHONEBOOK_MANIFEST", "~/custom/manifest.yaml")
    monkeypatch.setenv("PHONEBOOK_DOC", "~/custom/phonebook.md")

    args = build_parser().parse_args(["list"])

    assert args.manifest == Path.home() / "custom/manifest.yaml"
    assert args.phonebook == Path.home() / "custom/phonebook.md"


def test_existing_repo_relative_paths_win_over_xdg(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.delenv("PHONEBOOK_MANIFEST", raising=False)
    monkeypatch.delenv("PHONEBOOK_DOC", raising=False)
    (tmp_path / "secrets-manifest.yaml").write_text("schema_version: 1\nsecrets: []\n")
    doc = tmp_path / "docs/security"
    doc.mkdir(parents=True)
    (doc / "PHONEBOOK.md").write_text("# PHONEBOOK\n")

    args = build_parser().parse_args(["list"])

    assert args.manifest == Path("secrets-manifest.yaml")
    assert args.phonebook == Path("docs/security/PHONEBOOK.md")


def test_absent_repo_paths_fall_back_to_xdg_home(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("PHONEBOOK_MANIFEST", raising=False)
    monkeypatch.delenv("PHONEBOOK_DOC", raising=False)

    args = build_parser().parse_args(["list"])

    assert args.manifest == Path.home() / ".config/phonebook/secrets-manifest.yaml"
    assert args.phonebook == Path.home() / ".config/phonebook/PHONEBOOK.md"


def test_module_cli_resolves_config_home_without_repo_checkout(tmp_path):
    config = tmp_path / "config"
    (config / "phonebook").mkdir(parents=True)
    (config / "phonebook" / "secrets-manifest.yaml").write_text("schema_version: 1\nsecrets: []\n")
    env = {**os.environ, "XDG_CONFIG_HOME": str(config), "HOME": str(tmp_path / "home")}
    env.pop("SHELLOPTS", None)
    env.pop("PHONEBOOK_MANIFEST", None)
    env.pop("PHONEBOOK_DOC", None)
    proc = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "list"],
        capture_output=True, text=True, env=env, cwd=tmp_path,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""


def test_module_cli_smoke_with_explicit_manifest(tmp_path):
    manifest = tmp_path / "secrets.yaml"
    manifest.write_text("schema_version: 1\nsecrets: []\n")
    env = {**os.environ, "PHONEBOOK_MANIFEST": str(manifest)}
    env.pop("SHELLOPTS", None)
    proc = subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "list"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == ""
