# SPDX-License-Identifier: Apache-2.0
"""phonebook helper CLI — verb-allowlist, value-free, D4-invariant-aware."""
from __future__ import annotations  # PEP 604 `X | Y` compat for Apple Python 3.9
import argparse
import os
import sys
from pathlib import Path

ALLOWED_VERBS = ("use", "where", "list", "coverage", "find", "doctor", "init", "hook", "integrate", "reconcile")
REJECTED_VERBS = {"show", "get", "cat", "dump", "print", "export", "fetch", "read"}

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_GENERIC = 3
EXIT_NOT_FOUND = 4
EXIT_NO_SOT = 5
EXIT_XTRACE = 6
EXIT_STALE_PHONEBOOK = 7


def _default_config_path(env_name: str, filename: str, legacy_path: str) -> Path:
    """Resolve a default config path.

    Order: explicit env override, then the legacy repo-relative path when it
    exists, then the XDG config location. Falling through to XDG when the
    legacy path is absent keeps an installed copy working outside a checkout
    instead of failing on a path that was never there.
    """
    override = os.environ.get(env_name)
    if override:
        return Path(override).expanduser()
    legacy = Path(legacy_path)
    if legacy.exists():
        return legacy
    config_home = os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")
    return Path(config_home).expanduser() / "phonebook" / filename


def _check_xtrace() -> int:
    # NOTE: covers bash SHELLOPTS=xtrace only. zsh `setopt xtrace` is undetectable
    # via env; documented gap — see spec §10 residual 3.
    if os.environ.get("SHELLOPTS", "").find("xtrace") != -1:
        sys.stderr.write("ERROR: SHELLOPTS=xtrace detected — refusing (value leak risk)\n")
        return EXIT_XTRACE
    ps4 = os.environ.get("PS4", "")
    if ps4 and ps4 != "+ ":
        sys.stderr.write(f"ERROR: non-default PS4 detected — refusing\n")
        return EXIT_XTRACE
    return 0


def _check_startup_mtime(manifest_path: Path, phonebook_path: Path, verb: str) -> int:
    if not (manifest_path.exists() and phonebook_path.exists()):
        return 0
    # 2s grace window: a `git checkout` can write PHONEBOOK.md and the manifest
    # within the same second, with sub-second ordering that makes the doc look
    # "older" — a false positive that fatally blocked `use` (exit 7) even though
    # the two were committed together. Real staleness (manifest regenerated after
    # an edit) is always >> 2s newer. See memory
    # feedback_phonebook_use_exit7_stale_mtime_false_positive.
    if phonebook_path.stat().st_mtime < manifest_path.stat().st_mtime - 2.0:
        sys.stderr.write(
            "WARN: docs/security/PHONEBOOK.md is older than secrets-manifest.yaml — "
            "run `secret-rotate audit regen-phonebook`\n"
        )
        if verb == "use":
            return EXIT_STALE_PHONEBOOK
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phonebook",
        description="Value-free credential helper. Verbs: " + ", ".join(ALLOWED_VERBS),
        allow_abbrev=False,
        add_help=False,
    )
    parser.add_argument("-h", "--help", action="help", help="display usage message and exit")
    _default_manifest = _default_config_path(
        "PHONEBOOK_MANIFEST", "secrets-manifest.yaml", "secrets-manifest.yaml"
    )
    _default_doc = _default_config_path(
        "PHONEBOOK_DOC", "PHONEBOOK.md", "docs/security/PHONEBOOK.md"
    )
    parser.add_argument("--manifest", type=Path, default=_default_manifest)
    parser.add_argument("--phonebook", type=Path, default=_default_doc)
    sub = parser.add_subparsers(dest="verb", required=True)
    p_use = sub.add_parser("use", allow_abbrev=False, add_help=False,
                           help="run cmd with secret injected (no argv exposure)")
    p_use.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_use.add_argument("--env", dest="env_var", default=None,
                       help="inject secret via child env var instead of stdin")
    p_use.add_argument("name")
    p_use.add_argument("rest", nargs=argparse.REMAINDER, help="-- <cmd> [args...]")
    p_where = sub.add_parser("where", allow_abbrev=False, add_help=False,
                             help="display host=… format=… role=… rows; with --host, emit "
                                  "a leak-free in-place consume incantation")
    p_where.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_where.add_argument("name")
    p_where.add_argument("--host", default=None,
                         help="emit a ready-to-run leak-free consume incantation for this host")
    p_where.add_argument("--json", action="store_true", dest="json_out", help="emit structured JSON")
    p_where.add_argument("rest", nargs="*",
                         help="optional: -- <cmd> [args...] to inline into the incantation")
    p_list = sub.add_parser("list", allow_abbrev=False, add_help=False, help="list manifest names")
    p_list.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_list.add_argument("--host", default=None)
    p_list.add_argument("--json", action="store_true", dest="json_out", help="emit structured JSON")
    p_coverage = sub.add_parser("coverage", allow_abbrev=False, add_help=False,
                                help="env-var-vs-manifest scan")
    p_coverage.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_coverage.add_argument("--json", action="store_true", dest="json_out", help="emit structured JSON")
    p_find = sub.add_parser("find", allow_abbrev=False, add_help=False,
                            help="fuzzy-match a mental name to canonical key(s) (no values)")
    p_find.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_find.add_argument("term")
    p_find.add_argument("--json", action="store_true", dest="json_out", help="emit structured JSON")
    p_doctor = sub.add_parser("doctor", allow_abbrev=False, add_help=False,
                              help="value-free health report: resolution layer, manifest "
                                   "freshness vs main, SoT gaps, toolchain import check")
    p_doctor.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_doctor.add_argument("--json", action="store_true", dest="json_out", help="emit structured JSON")

    p_init = sub.add_parser("init", allow_abbrev=False, add_help=False,
                            help="scaffold ~/.config/phonebook starter config and manifest")
    p_init.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_init.add_argument("--dir", type=Path, default=None, dest="target_dir")

    p_hook = sub.add_parser("hook", allow_abbrev=False, add_help=False,
                            help="universal stdin-JSON PreToolUse/PostToolUse hook adapter")
    p_hook.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_hook.add_argument("phase", choices=["pre-tool", "post-tool"])

    p_integrate = sub.add_parser("integrate", allow_abbrev=False, add_help=False,
                                 help="install SKILL.md (and optional hooks/MCP) into agent TUIs")
    p_integrate.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_integrate.add_argument("--target", default="all", choices=["all", "universal", "agy", "claude", "opencode", "codex"])
    p_integrate.add_argument("--with-hooks", action="store_true")
    p_integrate.add_argument("--with-mcp", action="store_true")
    p_integrate.add_argument("--dry-run", action="store_true")

    p_reconcile = sub.add_parser("reconcile", allow_abbrev=False, add_help=False,
                                 help="pull-reconcile local host state against SoT generation metadata")
    p_reconcile.add_argument("-h", "--help", action="help", help="display usage message and exit")
    p_reconcile.add_argument("--host", default=None)
    p_reconcile.add_argument("--dry-run", action="store_true")
    return parser


def _detect_verb(tokens: list[str]) -> str | None:
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("--manifest", "--phonebook"):
            i += 2
            continue
        if tok.startswith("--manifest=") or tok.startswith("--phonebook="):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok
    return None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    extra_rest: list[str] = []
    if "--" in raw_argv:
        dash_idx = raw_argv.index("--")
        if _detect_verb(raw_argv[:dash_idx]) == "where":
            extra_rest = raw_argv[dash_idx + 1:]
            raw_argv = raw_argv[:dash_idx]
    args = parser.parse_args(raw_argv)
    if extra_rest:
        args.rest = list(args.rest) + extra_rest
    rc = _check_xtrace()
    if rc:
        return rc
    rc = _check_startup_mtime(args.manifest, args.phonebook, args.verb)
    if rc:
        return rc
    if args.verb == "list":
        from phonebook.resolve import cmd_list
        return cmd_list(args.manifest, args.host, json_out=args.json_out)
    if args.verb == "where":
        from phonebook.resolve import cmd_where
        return cmd_where(args.manifest, args.name, args.host, args.rest, json_out=args.json_out)
    if args.verb == "use":
        from phonebook.resolve import cmd_use
        return cmd_use(args.manifest, args.name, args.rest, env_var=args.env_var)
    if args.verb == "coverage":
        from phonebook.resolve import cmd_coverage
        return cmd_coverage(args.manifest, json_out=args.json_out)
    if args.verb == "find":
        from phonebook.resolve import cmd_find
        return cmd_find(args.manifest, args.term, json_out=args.json_out)
    if args.verb == "doctor":
        from phonebook.resolve import cmd_doctor
        return cmd_doctor(args.manifest, args.phonebook, json_out=args.json_out)
    if args.verb == "init":
        from phonebook.resolve import cmd_init
        return cmd_init(args.target_dir)
    if args.verb == "hook":
        from phonebook.interop import cmd_hook
        return cmd_hook(args.phase)
    if args.verb == "integrate":
        from phonebook.interop import cmd_integrate
        return cmd_integrate(
            args.target,
            with_hooks=args.with_hooks,
            with_mcp=args.with_mcp,
            dry_run=args.dry_run,
        )
    if args.verb == "reconcile":
        from phonebook.interop import cmd_reconcile
        return cmd_reconcile(args.manifest, args.host, dry_run=args.dry_run)
    return EXIT_GENERIC


if __name__ == "__main__":
    sys.exit(main())
