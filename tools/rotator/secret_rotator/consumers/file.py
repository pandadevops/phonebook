"""Local-file line-replace consumer.

Atomic write: writes to `<path>.tmp.<pid>` then `os.rename` onto target.
Auto-detects format by file extension:

- `.yaml` / `.yml` → top-level scalar key (`<key>: <value>`) OR nested
  scalar via dotted env_var path (`a.b.c`). Nested mode round-trips the
  whole document via PyYAML; loses comments but preserves data.
- everything else → `<key>=<value>` (dotenv style)

If a top-level (env) key is not present, the new line is appended (with
trailing newline). For nested yaml paths, all intermediate dicts are
created if missing.

Schema fields used:
  consumer.env_path  → file path (relative to repo root)
  consumer.env_var   → key name; for yaml may be dotted path (`a.b.c`)

The file is read + written as text (utf-8). Permissions on the new file
match the original (best-effort: copies mode bits via shutil.copymode).

Secret-handling: new_value flows in-memory only, never logged. tmpfile is
fsync'd before rename. On any failure the tmpfile is unlinked.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path

import yaml

from secret_rotator.schema import Consumer

YAML_EXTS = {".yaml", ".yml"}


def _yaml_quote(value: str) -> str:
    """Quote a YAML scalar safely for a one-line `key: value` form.

    Use double-quotes + JSON-style escaping. JSON is a strict subset of
    YAML 1.2 flow scalars, so json.dumps is a safe encoder.
    """
    return json.dumps(value, ensure_ascii=False)


def _replace_line(
    text: str,
    key: str,
    new_value: str,
    *,
    is_yaml: bool,
) -> tuple[str, bool]:
    """Top-level line replace. Used for env files + top-level yaml keys.

    Returns (new_text, replaced). replaced=False means key was appended.
    """
    if is_yaml:
        pattern = re.compile(rf"^{re.escape(key)}:[^\n]*$", re.MULTILINE)
        replacement = f"{key}: {_yaml_quote(new_value)}"
    else:
        pattern = re.compile(rf"^{re.escape(key)}=.*$", re.MULTILINE)
        replacement = f"{key}={new_value}"

    new_text, n = pattern.subn(replacement, text, count=1)
    if n:
        return new_text, True
    if not text.endswith("\n") and text:
        text += "\n"
    return text + replacement + "\n", False


def _set_nested_yaml(text: str, path: list[str], new_value: str) -> str:
    """Round-trip the YAML; set the leaf at the given dotted path.

    Trades comment preservation for nested-key support. PyYAML safe_load
    + safe_dump. Intermediate dicts are created on demand.
    """
    data = yaml.safe_load(text) if text.strip() else {}
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError(
            f"yaml file root is {type(data).__name__}, expected mapping for "
            f"nested-key write"
        )
    cur = data
    for k in path[:-1]:
        nxt = cur.get(k)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[k] = nxt
        cur = nxt
    cur[path[-1]] = new_value
    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False)


def _atomic_write(path: Path, content: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        if path.exists():
            shutil.copymode(path, tmp)
        os.rename(tmp, path)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


class FileConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
        repo_root: Path | None = None,
    ) -> tuple[str, str]:
        if not consumer.env_path:
            raise ValueError("file consumer requires env_path")

        root = repo_root or Path.cwd()
        target = (root / consumer.env_path).resolve() if not Path(consumer.env_path).is_absolute() else Path(consumer.env_path)

        # env_var unset → raw whole-file mode: the entire file content IS
        # the secret (bare-token files like ~/.gitlab_token — no KEY=
        # prefix, not yaml). Always 0600 since the file is, by definition,
        # nothing but a credential.
        raw_mode = not consumer.env_var

        target_label = (
            f"file:{consumer.env_path}#<raw>"
            if raw_mode
            else f"file:{consumer.env_path}#{consumer.env_var}"
        )

        if dry_run:
            return "skipped", target_label

        if raw_mode:
            target.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write(target, new_value if new_value.endswith("\n") else new_value + "\n")
            os.chmod(target, 0o600)
            return "ok", target_label

        is_yaml = target.suffix.lower() in YAML_EXTS

        if target.exists():
            text = target.read_text(encoding="utf-8")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            text = ""

        # Yaml + dotted env_var → nested write via round-trip.
        if is_yaml and "." in consumer.env_var:
            path = consumer.env_var.split(".")
            new_text = _set_nested_yaml(text, path, new_value)
        else:
            new_text, _replaced = _replace_line(
                text, consumer.env_var, new_value, is_yaml=is_yaml
            )
        _atomic_write(target, new_text)
        return "ok", target_label
