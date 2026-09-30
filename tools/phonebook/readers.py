"""Per-format readers. NEVER echoes value to stdout/stderr/argv."""
from __future__ import annotations  # PEP 604 compat (Apple Python 3.9)
import os
import subprocess
from pathlib import Path


def _rbw_get_value(vault_item: str) -> str:
    r = subprocess.run(["rbw", "get", "--field", "password", vault_item],
                       capture_output=True, text=True, check=True)
    return r.stdout.rstrip("\n")


def run_rbw_form(vault_item: str, cmd: list[str], prefer_stdin: bool, env_var: str | None = None) -> int:
    value = _rbw_get_value(vault_item)
    if prefer_stdin:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
        proc.communicate(input=value.encode())
        return proc.returncode
    env = {**os.environ}
    if env_var is None:
        raise ValueError("env-var form requires env_var name")
    env[env_var] = value
    return subprocess.call(cmd, env=env)


def run_sops_form(sops_path: str, sops_key: str, cmd: list[str]) -> int:
    src = subprocess.Popen(["sops", "--extract", f'["{sops_key}"]', "--decrypt", sops_path],
                           stdout=subprocess.PIPE)
    proc = subprocess.Popen(cmd, stdin=src.stdout)
    src.stdout.close()
    src.wait()
    if src.returncode != 0:
        proc.kill()
        proc.wait()
        return src.returncode
    proc.communicate()
    return proc.returncode


def run_ssh_key_form(path: str, cmd: list[str]) -> int:
    expanded = str(Path(path).expanduser())
    rebuilt = [cmd[0], "-i", expanded, *cmd[1:]] if cmd and cmd[0] in {"ssh", "scp", "sftp", "rsync"} else cmd
    return subprocess.call(rebuilt)


def run_flat_file_form(path: str, cmd: list[str], prefer_stdin: bool, env_var: str | None = None) -> int:
    value = Path(path).expanduser().read_text().rstrip("\n")
    if prefer_stdin:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
        proc.communicate(input=value.encode())
        return proc.returncode
    env = {**os.environ}
    if env_var is None:
        raise ValueError("env-var form requires env_var name")
    env[env_var] = value
    return subprocess.call(cmd, env=env)


def run_json_field_form(path: str, key: str, cmd: list[str]) -> int:
    src = subprocess.Popen(["jq", "-r", f".[\"{key}\"]", str(Path(path).expanduser())],
                           stdout=subprocess.PIPE)
    proc = subprocess.Popen(cmd, stdin=src.stdout)
    src.stdout.close()
    src.wait()
    if src.returncode != 0:
        proc.kill()
        proc.wait()
        return src.returncode
    proc.communicate()
    return proc.returncode


def run_n8n_credential_form(credential_id: str, cmd: list[str]) -> int:
    raise NotImplementedError(
        f"n8n_credential is PATCH-only (n8n API does not return values). "
        f"Use `phonebook use <source-key> -- n8n-cred-patch {credential_id} stdin` instead."
    )
