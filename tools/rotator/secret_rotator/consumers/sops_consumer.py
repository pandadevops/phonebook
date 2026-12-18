"""SOPS consumer — set a single field in a sops-encrypted YAML file.

Uses `sops --set` to mutate the encrypted file in place. The new value
is passed via `--set` argument; sops handles encryption with the
recipients defined in `.sops.yaml`.

Path resolution: `consumer.sops_path` is treated relative to the manifest
file's parent directory (which is repo root in v1).
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import yaml

from secret_rotator.schema import Consumer


class SopsConsumer:
    def read_current(
        self,
        consumer: Consumer,
        repo_root: Path | None = None,
    ) -> str | None:
        if not consumer.sops_path or not consumer.sops_field:
            return None
        if shutil.which("sops") is None:
            return None
        root = repo_root or Path.cwd()
        target = (root / consumer.sops_path).resolve()
        if not target.exists():
            return None
        res = subprocess.run(
            ["sops", "-d", str(target)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            return None
        data = yaml.safe_load(res.stdout) or {}
        val = data.get(consumer.sops_field)
        return str(val) if val is not None else None
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
        repo_root: Path | None = None,
    ) -> tuple[str, str]:
        if not consumer.sops_path or not consumer.sops_field:
            raise ValueError("sops consumer requires sops_path + sops_field")

        root = repo_root or Path.cwd()
        target = (root / consumer.sops_path).resolve()
        if not target.exists():
            raise FileNotFoundError(f"sops file not found: {target}")

        target_label = f"{consumer.sops_path}#{consumer.sops_field}"

        if dry_run:
            return "skipped", target_label

        set_arg = f'["{consumer.sops_field}"] {json.dumps(new_value)}'
        try:
            result = subprocess.run(
                ["sops", "--set", set_arg, str(target)],
                capture_output=True,
                text=True,
                check=False,
            )
        except FileNotFoundError as exc:
            raise RuntimeError("sops binary not on PATH") from exc
        if result.returncode != 0:
            raise RuntimeError(
                f"sops --set failed (rc={result.returncode}): {result.stderr.strip()}"
            )
        return "ok", target_label
