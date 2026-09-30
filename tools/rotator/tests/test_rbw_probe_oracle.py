"""The vault-existence probe must be an oracle, not a substring matcher.

`rbw list --fields name` prints ONE ITEM PER LINE and item names contain spaces
("GitLab Runner pi5-arm64"). The probe tokenised that output on whitespace and
asked whether the name was among the words — which is wrong in both directions
at once, from a 143-line list that became 214 tokens:

  false NEGATIVE  a multi-word item name could never be found, so add-source
                  refused to onboard items that demonstrably exist;
  false POSITIVE  any single word occurring inside some OTHER item's name
                  reported present, so `add-source … Runner` wrote a
                  `role: source_of_truth` claim naming an item that does not
                  exist — the precise orphan this guard exists to prevent.

These tests pin the probe against realistic `rbw` output, and the command-level
consequence: a false positive must not reach the manifest.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest
import yaml

from secret_rotator.cli import app
from secret_rotator.manifest_manager import _rbw_item_exists
from typer.testing import CliRunner

runner = CliRunner()

# Realistic `rbw list --fields name` output: one item per line, spaces allowed.
RBW_STDOUT = "\n".join([
    "Anthropic",
    "GitLab Runner pi5-arm64",
    "GitLab Runner acer-amd64",
    "gitlab-runner-pi5-staging",
    "gitea-pi5-d8vee-web",
    "Runner",
    "gitea-pi5-d8vee-web-archive",
    "something with  double  spaces",
]) + "\n"


def _probe(stdout: str, rc: int = 0):
    """Return a callable that runs the real probe against canned `rbw` stdout.

    The patch must still be active when the probe is *called*, so the context is
    entered by the returned closure, not by this factory.
    """
    from contextlib import contextmanager
    from types import SimpleNamespace

    @contextmanager
    def _active():
        proc = SimpleNamespace(returncode=rc, stdout=stdout, stderr="")
        with patch("subprocess.run", return_value=proc):
            yield

    def _run(name: str):
        with _active():
            return _rbw_item_exists(name)

    return _run


def test_multiword_name_found():
    """A real multi-word item must be reported present."""
    assert _probe(RBW_STDOUT)("GitLab Runner pi5-arm64") is True


def test_word_fragment_not_a_false_positive():
    """A word that only appears INSIDE another item's name is not an item."""
    # "Runner" is its own line here, so it must be found...
    assert _probe(RBW_STDOUT)("Runner") is True
    # ...but substrings of real items must not be.
    for absent in ("Runner pi5", "GitLab", "gitea-pi5", "pi5-arm64", "double"):
        assert _probe(RBW_STDOUT)(absent) is False, f"{absent!r} falsely reported present"


def test_exact_line_match_not_prefix():
    assert _probe(RBW_STDOUT)("gitea-pi5-d8vee-web") is True
    assert _probe(RBW_STDOUT)("gitea-pi5-d8vee-web-archive") is True
    assert _probe(RBW_STDOUT)("gitea-pi5-d8vee") is False


def test_absent_name_is_false():
    assert _probe(RBW_STDOUT)("not-a-real-item-xyz") is False


def test_probe_failure_is_unknown_not_false():
    """A failed probe must stay tri-state None — never collapse to 'absent' or 'present'."""
    assert _probe("", rc=1)("anything") is None


def test_probe_exception_is_unknown():
    import subprocess

    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("rbw", 30)):
        assert _rbw_item_exists("anything") is None
    with patch("subprocess.run", side_effect=OSError("no rbw")):
        assert _rbw_item_exists("anything") is None


def test_false_positive_never_reaches_the_manifest(tmp_path):
    """Command-level consequence: a name absent from the vault must not be written."""
    mf = tmp_path / "secrets-manifest.yaml"
    mf.write_text(yaml.safe_dump({"schema_version": 1, "secrets": []}, sort_keys=False))
    before = mf.read_bytes()

    # "Runner" appears only as a word inside "GitLab Runner pi5-arm64" in this vault.
    vault_without_runner = "\n".join(["GitLab Runner pi5-arm64", "gitea-pi5-d8vee-web"]) + "\n"
    with patch("secret_rotator.manifest_manager._rbw_item_exists", return_value=False):
        r = runner.invoke(app, ["manifest", "add-source", "Runner", "--manifest", str(mf)])
    assert r.exit_code == 3
    assert mf.read_bytes() == before

    # and the real probe, against that same vault, agrees it is absent
    assert _probe(vault_without_runner)("Runner") is False
    assert _probe(vault_without_runner)("GitLab Runner pi5-arm64") is True


@pytest.mark.parametrize("name", ["GitLab Runner pi5-arm64", "gitea-pi5-d8vee-web"])
def test_real_multiword_names_pass_the_probe(name):
    assert _probe(RBW_STDOUT)(name) is True
