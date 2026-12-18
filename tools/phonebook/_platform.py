# SPDX-License-Identifier: Apache-2.0
"""Cross-platform OS helpers for macOS, Linux, and Windows Subsystem for Linux (WSL2)."""
from __future__ import annotations

import contextlib
import os
import platform
import tempfile
import time
from pathlib import Path
from typing import Iterator


def is_wsl() -> bool:
    """Return True when running inside Windows Subsystem for Linux."""
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        release = platform.release().lower()
        if "microsoft" in release or "wsl" in release:
            return True
    except OSError:
        pass
    return False


def is_drvfs(path: Path) -> bool:
    """Return True if `path` appears to reside on a WSL2 Windows DrvFs mount (/mnt/<drive>/)."""
    if not is_wsl():
        return False
    parts = path.resolve().parts
    return len(parts) >= 3 and parts[1] == "mnt" and len(parts[2]) == 1 and parts[2].isalpha()


def sanitize_secret_stdin(raw: bytes | str) -> str:
    """Strip trailing CR/LF from secret material (handles Windows/WSL2 CRLF helpers)."""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="strict")
    else:
        text = raw
    return text.rstrip("\r\n")


def runtime_dir(app: str = "phonebook") -> Path:
    """Return a private 0700 runtime directory (XDG_RUNTIME_DIR or secure tempdir fallback)."""
    xdg_rt = os.environ.get("XDG_RUNTIME_DIR")
    base = Path(xdg_rt) if xdg_rt else Path(tempfile.gettempdir()) / f"{app}-{os.getuid()}"
    target = base / app if xdg_rt else base
    target.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(target, 0o700)
    except OSError:
        pass
    return target


def state_dir(app: str = "phonebook") -> Path:
    """Return XDG_STATE_HOME/<app> (default ~/.local/state/<app>)."""
    xdg_state = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    target = Path(xdg_state).expanduser() / app
    target.mkdir(parents=True, exist_ok=True)
    return target


def config_dir(app: str = "phonebook") -> Path:
    """Return XDG_CONFIG_HOME/<app> (default ~/.config/<app>)."""
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(xdg_cfg).expanduser() / app


@contextlib.contextmanager
def acquire_file_lock(lock_path: Path, timeout_sec: float = 0.0) -> Iterator[None]:
    """Acquire an advisory POSIX flock, falling back to atomic O_CREAT|O_EXCL on DrvFs/Windows."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt" or is_drvfs(lock_path):
        deadline = time.monotonic() + timeout_sec
        fd: int | None = None
        while True:
            try:
                fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.write(fd, f"{os.getpid()}\n".encode())
                break
            except FileExistsError as exc:
                if time.monotonic() >= deadline:
                    raise BlockingIOError(f"lock held: {lock_path}") from exc
                time.sleep(0.05)
        try:
            yield
        finally:
            if fd is not None:
                os.close(fd)
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass
        return

    import fcntl

    with open(lock_path, "a+") as fh:
        flags = fcntl.LOCK_EX | (0 if timeout_sec > 0 else fcntl.LOCK_NB)
        deadline = time.monotonic() + timeout_sec
        while True:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if timeout_sec <= 0 or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        try:
            yield
        finally:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
