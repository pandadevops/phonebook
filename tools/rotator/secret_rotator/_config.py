# SPDX-License-Identifier: Apache-2.0
"""Runtime configuration helpers for secret_rotator (reads user config.toml + env)."""
from __future__ import annotations

import os
import tomllib
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def _config_path() -> Path:
    override = os.environ.get("PHONEBOOK_CONFIG")
    if override:
        return Path(override).expanduser()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".config")
    return base / "phonebook" / "config.toml"


@lru_cache(maxsize=4)
def _load_config_cached(path_str: str, mtime_ns: int) -> dict[str, Any]:
    try:
        return tomllib.loads(Path(path_str).read_text())
    except OSError:
        return {}


def load_user_config() -> dict[str, Any]:
    """Load machine-local phonebook config.toml; returns {} when absent."""
    p = _config_path()
    try:
        st = p.stat()
    except OSError:
        return {}
    return _load_config_cached(str(p), st.st_mtime_ns)


def default_gitlab_base_url() -> str:
    """Return configured GitLab base URL ($PHONEBOOK_GITLAB_URL > config.toml > gitlab.com)."""
    env_url = os.environ.get("PHONEBOOK_GITLAB_URL", "").strip()
    if env_url:
        return env_url.rstrip("/")
    cfg = load_user_config()
    cfg_url = str((cfg.get("defaults") or {}).get("gitlab_base_url") or "").strip()
    if cfg_url:
        return cfg_url.rstrip("/")
    return "https://gitlab.com"


def default_gitlab_host() -> str:
    """Return hostname portion of default_gitlab_base_url()."""
    return urlparse(default_gitlab_base_url()).hostname or "gitlab.com"


def default_user_agent() -> str:
    """Return public HTTP User-Agent for outbound API calls."""
    return "phonebook-sec/0.2 (+https://github.com/pandadevops/phonebook)"


def never_ssh_hosts() -> frozenset[str]:
    """Return lowercased set of hosts/targets that SSH consumers/audits must skip."""
    items: set[str] = set()
    raw_env = os.environ.get("PHONEBOOK_NEVER_SSH_HOSTS", "")
    for part in raw_env.split(","):
        cleaned = part.strip().lower()
        if cleaned:
            items.add(cleaned)
    cfg = load_user_config()
    raw_cfg = (cfg.get("ssh") or {}).get("never_ssh_hosts") or []
    for part in raw_cfg:
        cleaned = str(part).strip().lower()
        if cleaned:
            items.add(cleaned)
    return frozenset(items)


def is_never_ssh(host: str) -> bool:
    """True when `host` (or user@host) is listed in never_ssh_hosts()."""
    blocked = never_ssh_hosts()
    if not blocked:
        return False
    norm = host.strip().lower()
    if norm in blocked:
        return True
    bare = norm.split("@", 1)[-1]
    return bare in blocked


def host_aliases() -> dict[str, str]:
    """Return optional IP/alias -> canonical host mapping from config.toml."""
    cfg = load_user_config()
    out: dict[str, str] = {}
    for section in (cfg.get("hosts") or {}).get("aliases"), cfg.get("host_aliases"):
        if isinstance(section, dict):
            for k, v in section.items():
                out[str(k)] = str(v)
    return out
