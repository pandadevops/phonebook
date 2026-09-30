"""nut_cred consumer — rotate a NUT credential across upsd.users + upsmon.conf (PAN-693).

NUT has two incompatible credential file shapes that the legacy `ssh_env`
consumer (KEY=value) cannot handle:

  /etc/nut/upsd.users   INI:  ``[user]`` block, ``password = <val>``
                              (+ ``instcmds`` / ``actions`` for admin users,
                              ``upsmon <role>`` for monitor users)
  /etc/nut/upsmon.conf  positional:  ``MONITOR ups@host N user <PASS> role``
                              — the password is field 5 of the matching line.

The rewrite logic is defined once in ``_NUT_REWRITE_SRC`` and is both
``exec``'d into this module (for import + unit tests) and shipped verbatim
as the remote sudo shim — so the tested logic is byte-identical to what
runs on the box. The new password is piped via stdin (never argv).

Reload order matters: ``upsd`` reads upsd.users, ``upsmon`` reads
upsmon.conf. Files are written first, then nut-server is reloaded,
then nut-monitor *immediately* (no verify gap) so upsmon never
authenticates with the old password against the new upsd.
"""
from __future__ import annotations

import logging
import os
import shlex
import subprocess

from secret_rotator.schema import Consumer

log = logging.getLogger("secret_rotator.consumers.nut_cred")

# Single source of truth for the rewrite contract. exec'd locally (tests
# import the names below) and shipped as the remote shim (no drift).
_NUT_REWRITE_SRC = r'''
import re as _re

def validate_nut_password(value):
    if not value or any(c.isspace() for c in value) or "#" in value:
        raise ValueError("nut password must be non-empty, no whitespace, no '#'")

_SECTION_RE = _re.compile(r"^\s*\[(?P<name>[^\]]+)\]\s*$")
_INDENT = "    "

def rewrite_upsd_users(src, user, password, instcmds=None, actions=None,
                       upsmon_role=None):
    validate_nut_password(password)
    lines = src.splitlines()
    out = []
    i, n = 0, len(lines)
    found = False
    while i < n:
        m = _SECTION_RE.match(lines[i])
        if m and m.group("name") == user:
            found = True
            out.append(lines[i]); i += 1
            body = []
            while i < n and not _SECTION_RE.match(lines[i]):
                body.append(lines[i]); i += 1
            indent = _INDENT
            for b in body:
                bm = _re.match(r"^(\s*)password\s*=", b)
                if bm:
                    indent = bm.group(1) or _INDENT
                    break
            seen = {"password": False, "instcmds": False,
                    "actions": False, "upsmon": False}
            newbody = []
            for b in body:
                if _re.match(r"^\s*password\s*=", b):
                    newbody.append(indent + "password = " + password)
                    seen["password"] = True
                elif instcmds is not None and _re.match(r"^\s*instcmds\s*=", b):
                    newbody.append(indent + "instcmds = " + instcmds)
                    seen["instcmds"] = True
                elif actions is not None and _re.match(r"^\s*actions\s*=", b):
                    newbody.append(indent + "actions = " + actions)
                    seen["actions"] = True
                elif upsmon_role is not None and _re.match(r"^\s*upsmon\s+\S+", b):
                    newbody.append(indent + "upsmon " + upsmon_role)
                    seen["upsmon"] = True
                else:
                    newbody.append(b)
            adds = []
            if not seen["password"]:
                adds.append(indent + "password = " + password)
            if instcmds is not None and not seen["instcmds"]:
                adds.append(indent + "instcmds = " + instcmds)
            if actions is not None and not seen["actions"]:
                adds.append(indent + "actions = " + actions)
            if upsmon_role is not None and not seen["upsmon"]:
                adds.append(indent + "upsmon " + upsmon_role)
            if adds:
                last = len(newbody)
                while last > 0 and newbody[last - 1].strip() == "":
                    last -= 1
                newbody = newbody[:last] + adds + newbody[last:]
            out.extend(newbody)
        else:
            out.append(lines[i]); i += 1
    result = "\n".join(out)
    if src.endswith("\n"):
        result += "\n"
    if not found:
        block = ["[" + user + "]", _INDENT + "password = " + password]
        if instcmds is not None:
            block.append(_INDENT + "instcmds = " + instcmds)
        if actions is not None:
            block.append(_INDENT + "actions = " + actions)
        if upsmon_role is not None:
            block.append(_INDENT + "upsmon " + upsmon_role)
        if result and not result.endswith("\n"):
            result += "\n"
        if result and not result.endswith("\n\n"):
            result += "\n"
        result += "\n".join(block) + "\n"
    return result

def rewrite_upsmon_conf(src, ups, user, new_password):
    validate_nut_password(new_password)
    pat = _re.compile(
        r"^(?P<pre>\s*MONITOR\s+" + _re.escape(ups) + r"\s+\S+\s+"
        + _re.escape(user) + r"\s+)(?P<pw>\S+)(?P<post>\s+\S+.*)$"
    )
    out, matched = [], False
    for line in src.splitlines():
        m = pat.match(line)
        if m:
            matched = True
            out.append(m.group("pre") + new_password + m.group("post"))
        else:
            out.append(line)
    if not matched:
        raise ValueError("no MONITOR line for ups=%r user=%r" % (ups, user))
    result = "\n".join(out)
    if src.endswith("\n"):
        result += "\n"
    return result
'''

# Bind the rewrite names into this module (import + unit tests use these).
exec(_NUT_REWRITE_SRC, globals())  # noqa: S102 — trusted in-repo source

_REMOTE_DRIVER = r'''
import sys, pathlib
_pw = sys.stdin.read().strip()
validate_nut_password(_pw)
_a = (sys.argv[1:] + ["-"] * 8)[:8]
upsd_path, upsmon_path, _user, _ups, _ic, _ac, _role, _passf = _a
def _n(x):
    return None if x == "-" else x
if _n(upsd_path):
    p = pathlib.Path(upsd_path)
    s = p.read_text() if p.exists() else ""
    p.write_text(rewrite_upsd_users(s, _user, _pw, _n(_ic), _n(_ac), _n(_role)))
if _n(upsmon_path):
    p = pathlib.Path(upsmon_path)
    p.write_text(rewrite_upsmon_conf(p.read_text(), _n(_ups), _user, _pw))
if _n(_passf):
    pathlib.Path(_passf).write_text(_pw + "\n")
print("nut_cred ok")
'''

_REMOTE_SHIM = _NUT_REWRITE_SRC + "\n" + _REMOTE_DRIVER


def _build_ssh_argv(host: str, ssh_key: str | None) -> list[str]:
    argv = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes"]
    if ssh_key:
        argv += ["-i", os.path.expanduser(ssh_key)]
    argv.append(host)
    return argv


class NutCredConsumer:
    def apply(
        self,
        consumer: Consumer,
        new_value: str,
        dry_run: bool = False,
    ) -> tuple[str, str]:
        if not consumer.host or not consumer.nut_user:
            raise ValueError("nut_cred consumer requires host + nut_user")
        if not (consumer.upsd_users_path or consumer.upsmon_conf_path):
            raise ValueError(
                "nut_cred consumer requires upsd_users_path and/or upsmon_conf_path"
            )
        validate_nut_password(new_value)  # noqa: F821 — exec-bound

        label = f"nut:{consumer.host}:{consumer.nut_user}"
        if dry_run:
            return "skipped", label

        ssh = _build_ssh_argv(consumer.host, consumer.ssh_key)
        params = [
            consumer.upsd_users_path or "-",
            consumer.upsmon_conf_path or "-",
            consumer.nut_user,
            consumer.upsmon_ups or "-",
            consumer.upsd_instcmds or "-",
            consumer.upsd_actions or "-",
            consumer.upsd_upsmon_role or "-",
            consumer.nut_pass_file or "-",
        ]
        remote = "sudo python3 -c " + shlex.quote(_REMOTE_SHIM) + " " + " ".join(
            shlex.quote(p) for p in params
        )
        r = subprocess.run(
            [*ssh, remote],
            input=new_value,
            text=True,
            capture_output=True,
            check=False,
        )
        if r.returncode != 0:
            raise RuntimeError(
                f"nut_cred write failed (rc={r.returncode}) on {consumer.host}: "
                f"{r.stderr.strip()[:200]}"
            )
        log.info("nut_cred %s write ok: %s", consumer.host, r.stdout.strip())

        # Ordered reload: nut-server (reads upsd.users) then nut-monitor
        # (reads upsmon.conf), immediately, no verify gap. systemd-managed
        # default — bare `upsd -c reload` fails fopen(/run/nut/upsd.pid) on
        # Debian/Ubuntu because the systemd unit injects $MAINPID via -P.
        mon = consumer.nut_reload_monitor_cmd or "sudo systemctl reload nut-monitor"
        # Only reload nut-server on primary hosts (upsd_users_path set).
        # Secondary hosts (upsmon_conf_path only) don't run nut-server.
        if consumer.upsd_users_path:
            srv = consumer.nut_reload_server_cmd or "sudo systemctl reload nut-server"
            rs = subprocess.run([*ssh, srv], capture_output=True, text=True, check=False)
            if rs.returncode != 0:
                raise RuntimeError(
                    f"nut-server reload failed on {consumer.host}: "
                    f"{rs.stderr.strip()[:200]}"
                )
        rm = subprocess.run([*ssh, mon], capture_output=True, text=True, check=False)
        if rm.returncode != 0:
            raise RuntimeError(
                f"nut-monitor reload failed on {consumer.host}: "
                f"{rm.stderr.strip()[:200]}"
            )

        return "ok", label
