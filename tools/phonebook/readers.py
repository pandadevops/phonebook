"""Per-format readers. NEVER echoes value to stdout/stderr/argv."""
from __future__ import annotations  # PEP 604 compat (Apple Python 3.9)
import os
import signal
import subprocess
import sys
from pathlib import Path


_RBW_TIMEOUT = 30.0  # rbw get is instant when the agent is unlocked; a locked
# agent can block on an unlock prompt it cannot show under MCP — fail fast.


def _rbw_get_value(vault_item: str) -> str:
    try:
        r = subprocess.run(["rbw", "get", "--field", "password", vault_item],
                           capture_output=True, text=True, check=True,
                           timeout=_RBW_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"rbw get did not finish within {_RBW_TIMEOUT:.0f}s — agent locked? "
            "run `rbw unlock`") from exc
    return r.stdout.rstrip("\n")


def _spawn_kwargs() -> dict:
    """Popen kwargs so the child (and its subprocess tree) lives in its own
    process group — required for timeout expiry to kill the whole tree, and
    so a detached grandchild cannot outlive the call holding our fds."""
    if sys.platform == "win32":
        return {}
    return {"start_new_session": True}


def _kill_tree(proc: subprocess.Popen) -> None:
    """SIGKILL the child's whole process group (best effort)."""
    try:
        if sys.platform != "win32":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _communicate(proc: subprocess.Popen, input: bytes | None,
                 timeout: float | None) -> None:
    """communicate() with optional timeout; on expiry kill the process tree
    and re-raise TimeoutExpired so callers fail closed with a redacted
    message instead of wedging the session on a hung child."""
    try:
        proc.communicate(input=input, timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        raise


def run_rbw_form(vault_item: str, cmd: list[str], prefer_stdin: bool,
                 env_var: str | None = None, timeout: float | None = None) -> int:
    value = _rbw_get_value(vault_item)
    if prefer_stdin:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, **_spawn_kwargs())
        _communicate(proc, value.encode(), timeout)
        return proc.returncode
    env = {**os.environ}
    if env_var is None:
        raise ValueError("env-var form requires env_var name")
    env[env_var] = value
    proc = subprocess.Popen(cmd, env=env, **_spawn_kwargs())
    _communicate(proc, None, timeout)
    return proc.returncode


def run_sops_form(sops_path: str, sops_key: str, cmd: list[str],
                  env_var: str | None = None, timeout: float | None = None) -> int:
    if env_var is not None:
        src = subprocess.run(
            ["sops", "--extract", f'["{sops_key}"]', "--decrypt", sops_path],
            capture_output=True, text=True, timeout=timeout,
        )
        if src.returncode != 0:
            return src.returncode
        env = {**os.environ, env_var: src.stdout.rstrip("\n")}
        proc = subprocess.Popen(cmd, env=env, **_spawn_kwargs())
        _communicate(proc, None, timeout)
        return proc.returncode
    src = subprocess.Popen(["sops", "--extract", f'["{sops_key}"]', "--decrypt", sops_path],
                           stdout=subprocess.PIPE, **_spawn_kwargs())
    proc = subprocess.Popen(cmd, stdin=src.stdout, **_spawn_kwargs())
    src.stdout.close()
    try:
        src.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(src)
        _kill_tree(proc)
        raise
    if src.returncode != 0:
        proc.kill()
        proc.wait()
        return src.returncode
    _communicate(proc, None, timeout)
    return proc.returncode


def run_ssh_key_form(path: str, cmd: list[str]) -> int:
    expanded = str(Path(path).expanduser())
    rebuilt = [cmd[0], "-i", expanded, *cmd[1:]] if cmd and cmd[0] in {"ssh", "scp", "sftp", "rsync"} else cmd
    return subprocess.call(rebuilt)


def run_flat_file_form(path: str, cmd: list[str], prefer_stdin: bool,
                       env_var: str | None = None, timeout: float | None = None) -> int:
    value = Path(path).expanduser().read_text().rstrip("\n")
    if prefer_stdin:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, **_spawn_kwargs())
        _communicate(proc, value.encode(), timeout)
        return proc.returncode
    env = {**os.environ}
    if env_var is None:
        raise ValueError("env-var form requires env_var name")
    env[env_var] = value
    return subprocess.call(cmd, env=env)


def run_json_field_form(path: str, key: str, cmd: list[str],
                        timeout: float | None = None) -> int:
    src = subprocess.Popen(["jq", "-r", f".[\"{key}\"]", str(Path(path).expanduser())],
                           stdout=subprocess.PIPE, **_spawn_kwargs())
    proc = subprocess.Popen(cmd, stdin=src.stdout, **_spawn_kwargs())
    src.stdout.close()
    try:
        src.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(src)
        _kill_tree(proc)
        raise
    if src.returncode != 0:
        proc.kill()
        proc.wait()
        return src.returncode
    _communicate(proc, None, timeout)
    return proc.returncode


def run_n8n_credential_form(credential_id: str, cmd: list[str]) -> int:
    raise NotImplementedError(
        f"n8n_credential is PATCH-only (n8n API does not return values). "
        f"Use `phonebook use <source-key> -- n8n-cred-patch {credential_id} stdin` instead."
    )
