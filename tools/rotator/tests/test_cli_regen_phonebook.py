import textwrap
from pathlib import Path
import yaml
from typer.testing import CliRunner
from secret_rotator.cli import app

runner = CliRunner()


def _fixture(tmp_path, body):
    p = tmp_path / "secrets-manifest.yaml"
    p.write_text(body)
    return p


def test_regen_basic(tmp_path):
    manifest = _fixture(tmp_path, textwrap.dedent("""
        schema_version: 1
        secrets:
          - name: anthropic-api-key
            classification: api
            provider: {kind: manual}
            consumers:
              - kind: vw_entry
                vw_item_name: anthropic-api-key-d8vee
            locations:
              - host: mac
                format: rbw
                role: source_of_truth
                vault_item: anthropic-api-key-d8vee
        """).strip())
    out = tmp_path / "PHONEBOOK.md"
    result = runner.invoke(app, ["audit", "regen-phonebook", "--manifest", str(manifest), "--out", str(out)])
    assert result.exit_code == 0, result.output
    text = out.read_text()
    assert "anthropic-api-key" in text
    assert "host=mac" in text
    assert "format=rbw" in text


def test_regen_no_values(tmp_path):
    """Output must never contain anything that looks like a secret value."""
    manifest = _fixture(tmp_path, textwrap.dedent("""
        schema_version: 1
        secrets:
          - name: my-key
            classification: api
            provider: {kind: manual}
            consumers:
              - kind: vw_entry
                vw_item_name: my-item
            locations:
              - host: mac
                format: rbw
                role: source_of_truth
                vault_item: my-item
        """).strip())
    out = tmp_path / "PHONEBOOK.md"
    runner.invoke(app, ["audit", "regen-phonebook", "--manifest", str(manifest), "--out", str(out)])
    text = out.read_text()
    import re
    assert not re.search(r"sk-ant-[A-Za-z0-9_-]{20,}", text)
    assert not re.search(r"glpat-[A-Za-z0-9_.-]{20,}", text)
    assert not re.search(r"[A-Fa-f0-9]{32,}", text)


def test_regen_atomic_write(tmp_path):
    """Verify atomic write — no .tmp file left behind on success."""
    manifest = _fixture(tmp_path, "schema_version: 1\nsecrets: []\n")
    out = tmp_path / "PHONEBOOK.md"
    out.write_text("OLD CONTENT")
    result = runner.invoke(app, ["audit", "regen-phonebook", "--manifest", str(manifest), "--out", str(out)])
    assert result.exit_code == 0
    assert not (tmp_path / "PHONEBOOK.md.tmp").exists()
