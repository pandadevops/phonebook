# SPDX-License-Identifier: Apache-2.0
"""Distribution, Apache-2.0 license/NOTICE, and unified wheel integrity tests."""
from __future__ import annotations

import shutil
import subprocess
import tomllib
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_apache_license_and_notice_files_present():
    lic = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in lic
    assert "Version 2.0, January 2004" in lic

    notice = (REPO_ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Apache License, Version 2.0" in notice
    assert "Trademark Notice" in notice


def test_root_pyproject_declares_apache_and_entrypoints():
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    proj = data["project"]
    assert proj["name"] == "phonebook-sec"
    assert proj["license"] == "Apache-2.0"
    assert set(proj["license-files"]) == {"LICENSE", "NOTICE"}
    assert set(proj["scripts"].keys()) >= {"phonebook", "secret-rotate", "phonebook-mcp"}
    eps = proj["entry-points"]
    assert set(eps["phonebook.backends"].keys()) >= {"rbw", "sops"}
    assert set(eps["phonebook.interconnects"].keys()) >= {"local", "vaultwarden", "sops"}


def test_module_versions_match_pyproject():
    import leakguard
    import phonebook
    import secret_rotator

    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    expected = data["project"]["version"]
    assert expected == "0.2.2"
    assert leakguard.__version__ == expected
    assert phonebook.__version__ == expected
    assert secret_rotator.__version__ == expected


def test_root_skills_match_module_skills():
    for name, rel in (
        ("phonebook", "tools/phonebook/skills/phonebook/SKILL.md"),
        ("rotator", "tools/rotator/skills/rotator/SKILL.md"),
    ):
        root_skill = REPO_ROOT / "skills" / name / "SKILL.md"
        mod_skill = REPO_ROOT / rel
        assert root_skill.is_file(), f"missing {root_skill}"
        assert root_skill.read_bytes() == mod_skill.read_bytes()


def test_built_wheel_bundles_license_notice_and_no_secrets(tmp_path: Path):
    import sys

    uv = shutil.which("uv")
    build_cmd = (
        [uv, "build", "--wheel", "--out-dir", str(tmp_path), str(REPO_ROOT)]
        if uv
        else [sys.executable, "-m", "pip", "wheel", "--no-deps", "--wheel-dir", str(tmp_path), str(REPO_ROOT)]
    )
    r = subprocess.run(
        build_cmd,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert r.returncode == 0, r.stderr
    wheels = list(tmp_path.glob("*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as zf:
        names = zf.namelist()
    assert any(n.endswith("/licenses/LICENSE") for n in names), names
    assert any(n.endswith("/licenses/NOTICE") for n in names), names
    assert any(n.startswith("leakguard/") for n in names)
    assert any(n.startswith("phonebook/") for n in names)
    assert any(n.startswith("secret_rotator/") for n in names)
    assert not any(".state/" in n or n.endswith(".env") for n in names)
