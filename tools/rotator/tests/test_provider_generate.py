"""GeneratorProvider tests (PAN-896).

rbw is shelled out, so subprocess is mocked — no real vault / CSPRNG hit.
Mirrors the mock style of test_consumer_vw_entry.py.
"""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from secret_rotator.consumers.vw_entry import VwEntryConsumer
from secret_rotator.providers.generate import (
    _RECIPE_FLAGS,
    GeneratorProvider,
    _rbw_bin,
    vault_item_state,
)
from secret_rotator.schema import Provider


@pytest.fixture
def provider() -> GeneratorProvider:
    return GeneratorProvider()


@pytest.fixture(autouse=True)
def _force_rbw_on_path(monkeypatch):
    # Pretend rbw is installed regardless of host.
    monkeypatch.setattr("secret_rotator.providers.generate.shutil.which", lambda _: "/usr/bin/rbw")
    monkeypatch.delenv("ROTATOR_VW_BIN", raising=False)


def _mock_run(stdout: str, returncode: int = 0):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="boom")

    return fake_run, captured


@pytest.mark.parametrize("recipe,expected_flags", [
    ("random", []),
    ("alphanum", ["--no-symbols"]),
    ("numeric", ["--only-numbers"]),
    ("passphrase", ["--diceware"]),
    ("nonconfusables", ["--nonconfusables"]),
])
def test_recipe_maps_to_rbw_flags(provider, monkeypatch, recipe, expected_flags):
    fake_run, captured = _mock_run("correct horse battery staple xyzzy")
    monkeypatch.setattr(subprocess, "run", fake_run)
    length = 5 if recipe == "passphrase" else 32
    p = Provider(kind="generate", key_name="x", generate_recipe=recipe, length=length)
    value, key_id = provider.create_new_value(p)
    assert value == "correct horse battery staple xyzzy"
    assert key_id.startswith(f"gen-{recipe}-")
    # cmd = [rbw, "generate", *flags, str(len)]
    assert captured["cmd"][:2] == ["/usr/bin/rbw", "generate"]
    assert captured["cmd"][2:-1] == expected_flags
    assert captured["cmd"][-1] == str(length)


def test_mint_capture_round_trip(provider, monkeypatch):
    """The acceptance test: a generate-recipe yields a value we could hand to
    a consumer. (Consumer write is covered by test_consumer_vw_entry.)"""
    fake_run, _ = _mock_run("dMKwIJyYlSpkKGEDqFpuTuUq")
    monkeypatch.setattr(subprocess, "run", fake_run)
    p = Provider(kind="generate", key_name="litellm-master-key", generate_recipe="alphanum", length=24)
    value, key_id = provider.create_new_value(p)
    assert value == "dMKwIJyYlSpkKGEDqFpuTuUq"
    assert len(value) == 24
    assert key_id.startswith("gen-alphanum-")


def test_missing_recipe_rejected(provider):
    p = Provider(kind="generate", key_name="x", length=32)
    with pytest.raises(RuntimeError, match="requires provider.generate_recipe"):
        provider.create_new_value(p)


def test_char_recipe_short_length_rejected(provider):
    p = Provider(kind="generate", key_name="x", generate_recipe="alphanum", length=8)
    with pytest.raises(RuntimeError, match="≥16 chars"):
        provider.create_new_value(p)


def test_passphrase_short_word_count_rejected(provider):
    p = Provider(kind="generate", key_name="x", generate_recipe="passphrase", length=2)
    with pytest.raises(RuntimeError, match="WORD count"):
        provider.create_new_value(p)


def test_value_pattern_guard_fails_loud(provider, monkeypatch):
    """Fail-loud: a hex pattern that rbw's base62 output can't satisfy must
    HARD-ERROR, not silently ship the wrong format."""
    fake_run, _ = _mock_run("dMKwIJyYlSpkKGEDqFpuTuUq")  # base62, not hex
    monkeypatch.setattr(subprocess, "run", fake_run)
    p = Provider(
        kind="generate", key_name="needs-hex", generate_recipe="alphanum",
        length=24, value_pattern=r"^[0-9a-f]+$",
    )
    with pytest.raises(RuntimeError, match="does not match required pattern"):
        provider.create_new_value(p)


def test_value_pattern_guard_passes_when_matching(provider, monkeypatch):
    fake_run, _ = _mock_run("18237270")
    monkeypatch.setattr(subprocess, "run", fake_run)
    p = Provider(
        kind="generate", key_name="pin", generate_recipe="numeric",
        length=16, value_pattern=r"^[0-9]+$", min_length=4,
    )
    value, _ = provider.create_new_value(p)
    assert value == "18237270"


def test_rbw_nonzero_exit_raises(provider, monkeypatch):
    fake_run, _ = _mock_run("", returncode=1)
    monkeypatch.setattr(subprocess, "run", fake_run)
    p = Provider(kind="generate", key_name="x", generate_recipe="random", length=32)
    with pytest.raises(RuntimeError, match="rbw generate exit 1"):
        provider.create_new_value(p)


def test_rbw_empty_output_raises(provider, monkeypatch):
    fake_run, _ = _mock_run("   ")
    monkeypatch.setattr(subprocess, "run", fake_run)
    p = Provider(kind="generate", key_name="x", generate_recipe="random", length=32)
    with pytest.raises(RuntimeError, match="empty value"):
        provider.create_new_value(p)


def test_rbw_missing_raises(provider, monkeypatch):
    monkeypatch.setattr("secret_rotator.providers.generate.shutil.which", lambda _: None)
    p = Provider(kind="generate", key_name="x", generate_recipe="random", length=32)
    with pytest.raises(RuntimeError, match="rbw not on PATH"):
        provider.create_new_value(p)


def test_rotator_vw_bin_override(monkeypatch):
    monkeypatch.setenv("ROTATOR_VW_BIN", "/opt/custom/rbw")
    assert _rbw_bin() == "/opt/custom/rbw"


def test_revoke_is_noop(provider):
    p = Provider(kind="generate", key_name="x", generate_recipe="random", length=32)
    assert provider.revoke_old(p, "gen-random-abc123") is None


# --- Idempotency-guard regression (PAN-896 mint incident 2026-05-29) ----------

@pytest.mark.parametrize("bin_name", ["rbw", "/opt/homebrew/bin/rbw"])
def test_entry_exists_basename_tolerant(monkeypatch, bin_name):
    """The bug: an absolute-path binary fell through to the `bw --pretty`
    branch, ran `rbw list --pretty`, errored, and reported absent. Both the
    bare name and the absolute path MUST select `rbw list` (no --pretty)."""
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return SimpleNamespace(returncode=0, stdout="alpha\nlitellm-master-key-artemis\nbeta\n", stderr="")

    monkeypatch.setattr("secret_rotator.consumers.vw_entry.subprocess.run", fake_run)
    found = VwEntryConsumer._entry_exists(bin_name, "litellm-master-key-artemis", {})
    assert found is True
    # rbw (by basename) → `list`, NOT `list --pretty`
    assert captured["cmd"] == [bin_name, "list"]


def test_vault_item_state_present(monkeypatch):
    monkeypatch.setattr("secret_rotator.providers.generate._rbw_bin", lambda: "/opt/homebrew/bin/rbw")
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: SimpleNamespace(returncode=0, stdout="x\nmy-item\ny\n", stderr=""),
    )
    assert vault_item_state("my-item") == "present"


def test_vault_item_state_absent(monkeypatch):
    monkeypatch.setattr("secret_rotator.providers.generate._rbw_bin", lambda: "/opt/homebrew/bin/rbw")
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: SimpleNamespace(returncode=0, stdout="x\ny\n", stderr=""),
    )
    assert vault_item_state("my-item") == "absent"


def test_vault_item_state_unknown_on_missing_bin(monkeypatch):
    monkeypatch.setattr("secret_rotator.providers.generate._rbw_bin", lambda: None)
    assert vault_item_state("my-item") == "unknown"


def test_vault_item_state_unknown_on_list_failure(monkeypatch):
    """FAIL CLOSED: a non-zero `rbw list` must report 'unknown', never 'absent'
    — the latter is what overwrote a live secret."""
    monkeypatch.setattr("secret_rotator.providers.generate._rbw_bin", lambda: "rbw")
    monkeypatch.setattr(
        subprocess, "run",
        lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="locked"),
    )
    assert vault_item_state("my-item") == "unknown"


def test_vault_item_state_unknown_on_timeout(monkeypatch):
    monkeypatch.setattr("secret_rotator.providers.generate._rbw_bin", lambda: "rbw")

    def boom(*a, **k):
        raise subprocess.TimeoutExpired(cmd="rbw list", timeout=15)

    monkeypatch.setattr(subprocess, "run", boom)
    assert vault_item_state("my-item") == "unknown"


def test_provider_registry_resolves_generate():
    from secret_rotator.providers import get_provider
    assert isinstance(get_provider("generate"), GeneratorProvider)


def test_all_recipes_have_flag_mapping():
    # Schema Literal and provider mapping must stay in lockstep.
    from secret_rotator.schema import Provider as P
    import typing
    recipe_field = P.model_fields["generate_recipe"]
    # Extract the Literal members from Optional[Literal[...]]
    args = typing.get_args(recipe_field.annotation)
    literal = next(a for a in args if a is not type(None))
    recipes = set(typing.get_args(literal))
    assert recipes == set(_RECIPE_FLAGS), (
        f"schema recipes {recipes} != provider flag map {set(_RECIPE_FLAGS)}"
    )
