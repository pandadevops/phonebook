"""PAN-998 (A) — `phonebook find <term>` maps a mental name to canonical key(s)
across name + var + env_var + env_path + vault_item, with cross-language synonyms
(db<->postgres). Never prints values. Exit non-zero on no match."""
import textwrap
import subprocess
import sys

from phonebook.resolve import _semantic_find


def _mf(tmp_path):
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    manifest.write_text(textwrap.dedent("""
        schema_version: 1
        secrets:
          - name: tg-bot-ponetepilas
            provider: {kind: manual}
            consumers:
              - {kind: ssh_env, host: d8vee@192.168.0.241, env_var: TELEGRAM_BOT_TOKEN, env_path: /x/sources.env}
          - name: servicios-staging-postgres
            provider: {kind: manual}
            consumers:
              - {kind: ssh_env, host: d8vee@192.168.0.243, env_var: DATABASE_URL, env_path: /x/staging.env}
          - name: psi-api-key-vm2
            provider: {kind: manual}
            locations:
              - {host: mac, format: rbw, role: source_of_truth, vault_item: psi-api-key-vm2}
        """).strip() + "\n")
    phonebook.write_text("# PHONEBOOK\n")
    return manifest, phonebook


def _run(mf, pb, *a):
    return subprocess.run([sys.executable, "-m", "phonebook.cli", "--manifest", str(mf),
                           "--phonebook", str(pb), *a], capture_output=True, text=True)


def test_find_by_name_substring(tmp_path):
    mf, pb = _mf(tmp_path)
    r = _run(mf, pb, "find", "ponetepilas")
    assert r.returncode == 0
    assert "tg-bot-ponetepilas" in r.stdout


def test_find_by_env_var(tmp_path):
    mf, pb = _mf(tmp_path)
    r = _run(mf, pb, "find", "TELEGRAM_BOT_TOKEN")
    assert r.returncode == 0
    assert "tg-bot-ponetepilas" in r.stdout


def test_find_synonym_db_to_postgres(tmp_path):
    """The real 'staging-db-url' miss: agent's mental name uses 'db', manifest uses 'postgres'."""
    mf, pb = _mf(tmp_path)
    r = _run(mf, pb, "find", "staging-db")
    assert r.returncode == 0
    assert "servicios-staging-postgres" in r.stdout


def test_find_no_match_exits_nonzero(tmp_path):
    mf, pb = _mf(tmp_path)
    r = _run(mf, pb, "find", "zzznomatchzzz")
    assert r.returncode != 0


def test_find_prints_no_values(tmp_path):
    mf, pb = _mf(tmp_path)
    r = _run(mf, pb, "find", "psi")
    assert r.returncode == 0
    assert "psi-api-key-vm2" in r.stdout
    assert "rbw" not in r.stdout.lower()  # vault_item indexed, but no read happens


def test_semantic_find_is_opt_in_and_metadata_only(monkeypatch):
    monkeypatch.setenv("TYPESAFE_PHONEBOOK_FIND", "live")
    seen = {}
    secrets = [{"name": "alpha-key", "locations": [{"host": "mac", "vault_item": "alpha-key"}],
                "consumers": [{"kind": "ssh_env", "host": "atlas", "env_var": "ALPHA_KEY"}]}]

    def fake(payload, key, timeout):
        seen.update(payload=payload, key=key, timeout=timeout)
        return {"answers": {"secret_name": {"choice": "alpha-key", "confidence": .9}}}

    monkeypatch.setenv("TYPESAFE_API_KEY", "test-key")
    choice, confidence = _semantic_find("the alpha credential", secrets, [], requester=fake)
    assert (choice, confidence) == ("alpha-key", .9)
    encoded = str(seen["payload"])
    assert "alpha-key" in encoded and "ALPHA_KEY" in encoded
    assert "secret-value" not in encoded


def test_semantic_find_rejects_low_confidence_and_unknown(monkeypatch):
    monkeypatch.setenv("TYPESAFE_PHONEBOOK_FIND", "live")
    monkeypatch.setenv("TYPESAFE_API_KEY", "test-key")
    secrets = [{"name": "alpha-key"}]
    low = _semantic_find("x", secrets, [], requester=lambda *args: {
        "answers": {"secret_name": {"choice": "alpha-key", "confidence": .2}}})
    unknown = _semantic_find("x", secrets, [], requester=lambda *args: {
        "answers": {"secret_name": {"choice": "no_match", "confidence": .9}}})
    assert low[0] is None
    assert unknown[0] is None
