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


def test_without_xdg_preserves_repo_relative_defaults(monkeypatch):
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("PHONEBOOK_MANIFEST", raising=False)
    monkeypatch.delenv("PHONEBOOK_DOC", raising=False)

    args = build_parser().parse_args(["list"])

    assert args.manifest == Path("secrets-manifest.yaml")
    assert args.phonebook == Path("docs/security/PHONEBOOK.md")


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
