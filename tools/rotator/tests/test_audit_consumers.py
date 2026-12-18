"""audit_consumers tests — never SSH .240, probe shape, coverage check."""
from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from secret_rotator.audit_consumers import (
    CoverageFinding,
    ProbeResult,
    audit_coverage,
    audit_ssh_env_consumers,
    is_never_ssh,
    probe_ssh_env,
)


@pytest.mark.parametrize(
    "host",
    [
        "192.168.0.240",
        "dreamfyre",
        "d8vee@192.168.0.240",
        "d8vee@dreamfyre",
    ],
)
def test_never_ssh_hosts_blocked(host, monkeypatch):
    monkeypatch.setenv("PHONEBOOK_NEVER_SSH_HOSTS", "192.168.0.240,dreamfyre")
    assert is_never_ssh(host) is True


@pytest.mark.parametrize(
    "host",
    [
        "192.168.0.243",
        "atlas",
        "d8vee@192.168.0.242",
        "",
        None,
    ],
)
def test_safe_hosts_pass(host):
    assert is_never_ssh(host or "") is False


def test_probe_skips_dreamfyre(monkeypatch):
    monkeypatch.setenv("PHONEBOOK_NEVER_SSH_HOSTS", "192.168.0.240,dreamfyre")
    r = probe_ssh_env("any", "d8vee@192.168.0.240", None, "/anything")
    assert r.status == "skipped:never-ssh-policy"
    assert "never_ssh_hosts" in r.detail


def test_probe_ok_when_ssh_returns_ok():
    run = mock.MagicMock()
    run.returncode = 0
    run.stdout = "OK"
    run.stderr = ""
    with mock.patch("subprocess.run", return_value=run):
        r = probe_ssh_env("svc", "d8vee@192.168.0.243", "/key", "/etc/foo.env",
                          ssh_binary="/usr/bin/ssh")
    assert r.status == "ok"


def test_probe_missing_when_ssh_returns_missing():
    run = mock.MagicMock()
    run.returncode = 0
    run.stdout = "MISSING"
    run.stderr = ""
    with mock.patch("subprocess.run", return_value=run):
        r = probe_ssh_env("svc", "d8vee@192.168.0.243", "/key", "/etc/foo.env",
                          ssh_binary="/usr/bin/ssh")
    assert r.status == "missing"


def test_probe_unreachable_on_ssh_failure():
    run = mock.MagicMock()
    run.returncode = 255
    run.stdout = ""
    run.stderr = "ssh: connect refused"
    with mock.patch("subprocess.run", return_value=run):
        r = probe_ssh_env("svc", "d8vee@192.168.0.243", "/key", "/etc/foo.env",
                          ssh_binary="/usr/bin/ssh")
    assert r.status == "unreachable"
    assert "rc=255" in r.detail


def test_probe_unreachable_on_timeout():
    import subprocess
    with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("ssh", 5)):
        r = probe_ssh_env("svc", "atlas", None, "/etc/foo.env",
                          ssh_binary="/usr/bin/ssh", timeout_sec=5)
    assert r.status == "unreachable"
    assert "timed out" in r.detail


def test_probe_uses_batchmode_and_identity():
    captured = {}
    run = mock.MagicMock()
    run.returncode = 0
    run.stdout = "OK"
    run.stderr = ""

    def fake_run(cmd, *args, **kwargs):
        captured["cmd"] = cmd
        return run

    with mock.patch("subprocess.run", side_effect=fake_run):
        probe_ssh_env("svc", "atlas", "/key", "/etc/foo.env",
                      ssh_binary="/usr/bin/ssh")
    assert "-o" in captured["cmd"]
    assert "BatchMode=yes" in captured["cmd"]
    assert "/key" in captured["cmd"]


def test_audit_walks_every_ssh_env(monkeypatch):
    manifest = {
        "secrets": [
            {
                "name": "a",
                "consumers": [
                    {"kind": "ssh_env", "host": "atlas", "env_path": "/x", "ssh_key": "/k"},
                    {"kind": "vw_entry"},
                ],
            },
            {
                "name": "b",
                "consumers": [
                    {"kind": "ssh_env", "host": "d8vee@192.168.0.240", "env_path": "/y"},
                ],
            },
        ],
    }

    def fake_probe(name, host, key, env_path, **kw):
        return ProbeResult(name, host, env_path, "ok")

    monkeypatch.setattr("secret_rotator.audit_consumers.probe_ssh_env", fake_probe)

    results = audit_ssh_env_consumers(manifest)
    assert len(results) == 2
    assert {(r.secret_name, r.host) for r in results} == {
        ("a", "atlas"),
        ("b", "d8vee@192.168.0.240"),
    }


def test_unmanaged_skips_allowlist(tmp_path: Path):
    from secret_rotator.audit_consumers import audit_unmanaged_env_vars
    manifest = {"secrets": []}
    (tmp_path / "ci.yml").write_text("PATH=/usr/bin\nCI_COMMIT_BRANCH=main\nMY_TOKEN=abc\n")
    findings = audit_unmanaged_env_vars(manifest, tmp_path)
    flagged = {f.env_var for f in findings}
    assert "PATH" not in flagged
    assert "CI_COMMIT_BRANCH" not in flagged
    assert "MY_TOKEN" in flagged


def test_unmanaged_skips_when_in_manifest(tmp_path: Path):
    from secret_rotator.audit_consumers import audit_unmanaged_env_vars
    manifest = {
        "secrets": [{"name": "a", "consumers": [{"kind": "ssh_env", "env_var": "MY_TOKEN"}]}],
    }
    (tmp_path / "app.env").write_text("MY_TOKEN=abc\nUNTRACKED_API_KEY=xyz\n")
    findings = audit_unmanaged_env_vars(manifest, tmp_path)
    flagged = {f.env_var for f in findings}
    assert "MY_TOKEN" not in flagged
    assert "UNTRACKED_API_KEY" in flagged


def test_unmanaged_requires_secret_suffix(tmp_path: Path):
    from secret_rotator.audit_consumers import audit_unmanaged_env_vars
    manifest = {"secrets": []}
    (tmp_path / "x.env").write_text("FOO=1\nBAR=2\nBAZ=3\nMY_SECRET=v\n")
    findings = audit_unmanaged_env_vars(manifest, tmp_path)
    flagged = {f.env_var for f in findings}
    assert "FOO" not in flagged
    assert "BAR" not in flagged
    assert "MY_SECRET" in flagged


def test_unmanaged_skips_dotted_ini_keys(tmp_path: Path):
    """Dotted forms like `anthropic.api_key` are config keys, not env vars."""
    from secret_rotator.audit_consumers import audit_unmanaged_env_vars
    manifest = {"secrets": []}
    (tmp_path / "config.yml").write_text("anthropic.api_key: ${ANTHROPIC_API_KEY}\n")
    findings = audit_unmanaged_env_vars(manifest, tmp_path)
    flagged = {f.env_var for f in findings}
    # ANTHROPIC_API_KEY IS flagged (real env var ref)
    assert "ANTHROPIC_API_KEY" in flagged
    # but the dotted ini key is NOT
    assert "anthropic.api_key" not in flagged


def test_unmanaged_extra_allowlist(tmp_path: Path):
    from secret_rotator.audit_consumers import audit_unmanaged_env_vars
    manifest = {"secrets": []}
    (tmp_path / "x.env").write_text("CUSTOM_INTERNAL_TOKEN=v\n")
    base = {f.env_var for f in audit_unmanaged_env_vars(manifest, tmp_path)}
    assert "CUSTOM_INTERNAL_TOKEN" in base
    with_allow = {f.env_var for f in audit_unmanaged_env_vars(
        manifest, tmp_path, extra_allowlist=["CUSTOM_INTERNAL_TOKEN"])}
    assert "CUSTOM_INTERNAL_TOKEN" not in with_allow


def test_audit_coverage_combines_both_directions(tmp_path: Path):
    from secret_rotator.audit_consumers import audit_coverage
    manifest = {
        "secrets": [
            {"name": "ghost", "consumers": [{"kind": "ssh_env", "env_var": "NEVER_USED_TOKEN"}]},
        ],
    }
    (tmp_path / "x.env").write_text("LIVE_API_KEY=v\n")
    findings = audit_coverage(manifest, tmp_path)
    kinds = {(f.env_var, f.kind) for f in findings}
    assert ("NEVER_USED_TOKEN", "orphan_consumer") in kinds
    assert ("LIVE_API_KEY", "unmanaged_env_var") in kinds


def test_audit_coverage_flags_orphan(tmp_path: Path):
    manifest = {
        "secrets": [
            {
                "name": "ghost",
                "consumers": [
                    {"kind": "ssh_env", "env_var": "NEVER_REFERENCED_VAR_XYZ"},
                ],
            },
            {
                "name": "real",
                "consumers": [
                    {"kind": "ssh_env", "env_var": "MY_TOKEN"},
                ],
            },
        ],
    }
    (tmp_path / "app.env").write_text("MY_TOKEN=abc\n")
    findings = audit_coverage(manifest, tmp_path)
    assert any(f.env_var == "NEVER_REFERENCED_VAR_XYZ" and f.kind == "orphan_consumer" for f in findings)
    assert not any(f.env_var == "MY_TOKEN" for f in findings)
