"""PAN-998 — `phonebook where <key> --host <h>` emits a leak-free in-place
consume incantation built from consumers[] (host/ssh_key/env_path/env_var).
Never prints a secret value (it emits a template; the value stays on the remote)."""
import textwrap
import subprocess
import sys


def _manifest(tmp_path, body: str):
    manifest = tmp_path / "secrets-manifest.yaml"
    phonebook = tmp_path / "PHONEBOOK.md"
    manifest.write_text(textwrap.dedent(body).strip() + "\n")
    phonebook.write_text("# PHONEBOOK\n")
    return manifest, phonebook


def _run(manifest, phonebook, *args):
    return subprocess.run(
        [sys.executable, "-m", "phonebook.cli", "--manifest", str(manifest),
         "--phonebook", str(phonebook), *args],
        capture_output=True, text=True,
    )


SSH_ENV_MANIFEST = """
schema_version: 1
host_aliases:
  pi4: "192.168.0.241"
secrets:
  - name: tg-bot-ponetepilas
    provider: {kind: manual}
    locations:
      - {host: mac, format: rbw, role: source_of_truth, vault_item: tg-bot-ponetepilas}
    consumers:
      - kind: ssh_env
        host: d8vee@192.168.0.241
        ssh_key: ~/.ssh/n8n_pi
        env_path: /home/d8vee/ponetepilas/sources.env
        env_var: TELEGRAM_BOT_TOKEN
        verify: {kind: tg_get_me}
"""


def test_where_host_emits_consume_incantation(tmp_path):
    manifest, phonebook = _manifest(tmp_path, SSH_ENV_MANIFEST)
    r = _run(manifest, phonebook, "where", "tg-bot-ponetepilas", "--host", "192.168.0.241")
    assert r.returncode == 0, r.stderr
    out = r.stdout
    # the ready-to-run incantation, fully built from consumers[]
    assert "ssh -i ~/.ssh/n8n_pi d8vee@192.168.0.241" in out
    assert "set -a && . /home/d8vee/ponetepilas/sources.env" in out
    # tells the agent which var holds the secret, but never a value
    assert "TELEGRAM_BOT_TOKEN" in out


def test_where_host_resolves_friendly_alias(tmp_path):
    manifest, phonebook = _manifest(tmp_path, SSH_ENV_MANIFEST)
    r = _run(manifest, phonebook, "where", "tg-bot-ponetepilas", "--host", "pi4")
    assert r.returncode == 0, r.stderr
    assert "d8vee@192.168.0.241" in r.stdout


def test_where_host_emits_verify_separately(tmp_path):
    """Verify line MUST be separate from consume (half-rotation false-green safety)."""
    manifest, phonebook = _manifest(tmp_path, SSH_ENV_MANIFEST)
    r = _run(manifest, phonebook, "where", "tg-bot-ponetepilas", "--host", "192.168.0.241")
    assert r.returncode == 0
    # a clearly-labeled, separate verify affordance — not folded into the consume line
    low = r.stdout.lower()
    assert "verify" in low
    consume_line = next(l for l in r.stdout.splitlines() if l.startswith("ssh "))
    assert "verify" not in consume_line.lower()


def test_where_host_inlines_trailing_cmd(tmp_path):
    manifest, phonebook = _manifest(tmp_path, SSH_ENV_MANIFEST)
    r = _run(manifest, phonebook, "where", "tg-bot-ponetepilas", "--host", "192.168.0.241",
             "--", "alembic", "current")
    assert r.returncode == 0
    assert "alembic current" in r.stdout
    assert "<your-cmd>" not in r.stdout


def test_where_host_unknown_host_fails_loud(tmp_path):
    manifest, phonebook = _manifest(tmp_path, SSH_ENV_MANIFEST)
    r = _run(manifest, phonebook, "where", "tg-bot-ponetepilas", "--host", "nonexistent")
    assert r.returncode != 0
    assert "no" in (r.stdout + r.stderr).lower() and "nonexistent" in (r.stdout + r.stderr)


UNSUPPORTED_MANIFEST = """
schema_version: 1
secrets:
  - name: kuma-token
    provider: {kind: manual}
    locations:
      - {host: mac, format: rbw, role: source_of_truth, vault_item: kuma-token}
    consumers:
      - kind: sqlite_field
        host: d8vee@192.168.0.241
        db_path: /x/kuma.db
"""


def test_where_host_unsupported_kind_fails_loud(tmp_path):
    """sqlite_field/n8n_credential/gitlab-ci-var have no in-place env recipe —
    must fail loud naming the kind, NEVER silent-empty (which reads as 'no path' = agent greps)."""
    manifest, phonebook = _manifest(tmp_path, UNSUPPORTED_MANIFEST)
    r = _run(manifest, phonebook, "where", "kuma-token", "--host", "192.168.0.241")
    assert r.returncode != 0
    assert "sqlite_field" in (r.stdout + r.stderr)


def test_where_without_host_unchanged(tmp_path):
    """Regression: plain `where <key>` still prints locations rows."""
    manifest, phonebook = _manifest(tmp_path, SSH_ENV_MANIFEST)
    r = _run(manifest, phonebook, "where", "tg-bot-ponetepilas")
    assert r.returncode == 0
    assert "host=mac" in r.stdout
    assert "format=rbw" in r.stdout
    # no incantation when --host absent
    assert "ssh -i" not in r.stdout


def test_where_host_never_prints_value(tmp_path):
    """The emit path reads NO secret value — it builds a template from metadata only."""
    manifest, phonebook = _manifest(tmp_path, SSH_ENV_MANIFEST)
    r = _run(manifest, phonebook, "where", "tg-bot-ponetepilas", "--host", "192.168.0.241")
    # nothing that looks like a vault read happened; output is pure template
    assert "rbw" not in r.stdout.lower()
