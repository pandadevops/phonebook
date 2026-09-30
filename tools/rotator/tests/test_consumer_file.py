"""FileConsumer tests — atomic line-replace, env vs yaml autodetect."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from secret_rotator.consumers.file import FileConsumer, _replace_line, _set_nested_yaml
from secret_rotator.schema import Consumer


@pytest.fixture
def consumer() -> FileConsumer:
    return FileConsumer()


def test_env_replace_existing_line(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "config.env"
    target.write_text("FOO=old\nBAR=keep\n")
    c = Consumer(kind="file", env_path="config.env", env_var="FOO")
    status, label = consumer.apply(c, "newval", repo_root=tmp_path)
    assert status == "ok"
    assert label == "file:config.env#FOO"
    assert target.read_text() == "FOO=newval\nBAR=keep\n"


def test_env_appends_when_missing(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "config.env"
    target.write_text("OTHER=keep\n")
    c = Consumer(kind="file", env_path="config.env", env_var="NEW")
    consumer.apply(c, "v1", repo_root=tmp_path)
    assert target.read_text() == "OTHER=keep\nNEW=v1\n"


def test_yaml_replace_top_level(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "creds.yaml"
    target.write_text("foo: old\nbar: keep\n")
    c = Consumer(kind="file", env_path="creds.yaml", env_var="foo")
    consumer.apply(c, "new value", repo_root=tmp_path)
    text = target.read_text()
    assert 'foo: "new value"' in text
    assert "bar: keep" in text


def test_yaml_quotes_special_chars(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "creds.yml"
    target.write_text("token: x\n")
    c = Consumer(kind="file", env_path="creds.yml", env_var="token")
    consumer.apply(c, 'has "quotes" and: colons', repo_root=tmp_path)
    text = target.read_text()
    assert 'token: "has \\"quotes\\" and: colons"' in text


def test_creates_file_if_missing(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "sub" / "new.env"
    c = Consumer(kind="file", env_path="sub/new.env", env_var="K")
    consumer.apply(c, "v", repo_root=tmp_path)
    assert target.exists()
    assert target.read_text() == "K=v\n"


def test_dry_run_skips_write(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "config.env"
    target.write_text("FOO=old\n")
    c = Consumer(kind="file", env_path="config.env", env_var="FOO")
    status, _ = consumer.apply(c, "newval", dry_run=True, repo_root=tmp_path)
    assert status == "skipped"
    assert target.read_text() == "FOO=old\n"


def test_missing_fields_rejected(consumer: FileConsumer, tmp_path: Path):
    c = Consumer(kind="file", env_var="X")
    with pytest.raises(ValueError, match="env_path"):
        consumer.apply(c, "v", repo_root=tmp_path)


def test_atomic_write_preserves_mode(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "config.env"
    target.write_text("FOO=old\n")
    target.chmod(0o600)
    c = Consumer(kind="file", env_path="config.env", env_var="FOO")
    consumer.apply(c, "newval", repo_root=tmp_path)
    assert (target.stat().st_mode & 0o777) == 0o600


def test_replace_line_only_replaces_first():
    text = "K=a\nK=b\n"
    new_text, replaced = _replace_line(text, "K", "X", is_yaml=False)
    assert replaced is True
    assert new_text == "K=X\nK=b\n"


def test_nested_yaml_replace(consumer: FileConsumer, tmp_path: Path):
    """Dotted env_var navigates nested mapping; leaf updated, siblings preserved."""
    target = tmp_path / "config.yaml"
    target.write_text(
        "anthropic:\n"
        "  api_key: OLD_ANT\n"
        "  model: sonnet\n"
        "n8n:\n"
        "  environments:\n"
        "    dev:\n"
        "      url: http://example/api\n"
        "      rest_api_key: OLD_JWT\n"
    )
    c = Consumer(
        kind="file",
        env_path="config.yaml",
        env_var="n8n.environments.dev.rest_api_key",
    )
    status, _ = consumer.apply(c, "NEW_JWT_VALUE_LONG_ENOUGH", repo_root=tmp_path)
    assert status == "ok"
    import yaml
    data = yaml.safe_load(target.read_text())
    assert data["n8n"]["environments"]["dev"]["rest_api_key"] == "NEW_JWT_VALUE_LONG_ENOUGH"
    assert data["n8n"]["environments"]["dev"]["url"] == "http://example/api"
    assert data["anthropic"]["api_key"] == "OLD_ANT"
    assert data["anthropic"]["model"] == "sonnet"


# --- raw whole-file mode (env_var unset) — bare credential files like
#     ~/.gitlab_token: the whole file content IS the token, no KEY= prefix.

def test_raw_mode_writes_whole_file(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "gitlab_token"
    target.write_text("old-token-value\n")
    c = Consumer(kind="file", env_path="gitlab_token")  # env_var unset → raw
    status, label = consumer.apply(c, "glpat-NEWTOKEN", repo_root=tmp_path)
    assert status == "ok"
    assert label == "file:gitlab_token#<raw>"
    assert target.read_text() == "glpat-NEWTOKEN\n"


def test_raw_mode_creates_missing_file_0600(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "sub" / "gitlab_token"
    c = Consumer(kind="file", env_path="sub/gitlab_token")
    consumer.apply(c, "glpat-X", repo_root=tmp_path)
    assert target.read_text() == "glpat-X\n"
    # bare credential file must be 0600 even when freshly created
    assert (target.stat().st_mode & 0o777) == 0o600


def test_raw_mode_forces_0600_on_existing_loose_file(
    consumer: FileConsumer, tmp_path: Path
):
    target = tmp_path / "gitlab_token"
    target.write_text("old\n")
    target.chmod(0o644)
    c = Consumer(kind="file", env_path="gitlab_token")
    consumer.apply(c, "glpat-X", repo_root=tmp_path)
    assert (target.stat().st_mode & 0o777) == 0o600


def test_raw_mode_dry_run_skips(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "gitlab_token"
    target.write_text("old\n")
    c = Consumer(kind="file", env_path="gitlab_token")
    status, _ = consumer.apply(c, "glpat-X", dry_run=True, repo_root=tmp_path)
    assert status == "skipped"
    assert target.read_text() == "old\n"


def test_raw_mode_absolute_path(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "abs_token"
    c = Consumer(kind="file", env_path=str(target))  # absolute, no repo_root join
    consumer.apply(c, "glpat-ABS", repo_root=tmp_path)
    assert target.read_text() == "glpat-ABS\n"


def test_nested_yaml_creates_intermediates(consumer: FileConsumer, tmp_path: Path):
    target = tmp_path / "config.yaml"
    target.write_text("foo: bar\n")
    c = Consumer(kind="file", env_path="config.yaml", env_var="a.b.c")
    consumer.apply(c, "v", repo_root=tmp_path)
    import yaml
    data = yaml.safe_load(target.read_text())
    assert data["a"]["b"]["c"] == "v"
    assert data["foo"] == "bar"


def test_nested_yaml_root_must_be_mapping(tmp_path: Path):
    target = tmp_path / "config.yaml"
    target.write_text("- list\n- root\n")
    with pytest.raises(ValueError, match="expected mapping"):
        _set_nested_yaml(target.read_text(), ["a", "b"], "v")


def test_top_level_yaml_still_uses_line_replace(consumer: FileConsumer, tmp_path: Path):
    """No dot in env_var → line-replace path (preserves comments)."""
    target = tmp_path / "creds.yaml"
    target.write_text("# comment\nfoo: old\nbar: keep\n")
    c = Consumer(kind="file", env_path="creds.yaml", env_var="foo")
    consumer.apply(c, "new value", repo_root=tmp_path)
    text = target.read_text()
    assert "# comment" in text
    assert 'foo: "new value"' in text


def test_set_nested_helper_basic():
    out = _set_nested_yaml("a:\n  b: old\n", ["a", "b"], "new")
    import yaml
    assert yaml.safe_load(out) == {"a": {"b": "new"}}


def test_set_nested_helper_empty_text():
    out = _set_nested_yaml("", ["x", "y"], "z")
    import yaml
    assert yaml.safe_load(out) == {"x": {"y": "z"}}
