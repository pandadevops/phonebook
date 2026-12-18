#!/usr/bin/env bash
# Install this repo's Python modules for the current user, and (on hosts that
# use the PAN-1090 resolver layout) write the ~/.local/bin/phonebook shim.
#
# Usage:
#   bash scripts/install-phonebook.sh
#     full install: venv + console scripts + resolver shim (policy below)
#   PHONEBOOK_SHIM_ONLY=1 bash scripts/install-phonebook.sh
#     refresh ONLY the resolver shim — no venv, no pip, no network
#   PHONEBOOK_INSTALL_DIR=/path/to/checkout bash scripts/install-phonebook.sh
#
# Shim policy (PHONEBOOK_WRITE_SHIM):
#   1        always write the resolver shim to $PHONEBOOK_BIN_DIR/phonebook
#   0        never write it; link the venv console script instead
#   unset    auto: write the shim when the PAN-1090 host layout exists
#            ($HOME/infra-manager) or an existing shim is being refreshed;
#            otherwise link the venv console script (portable install).
#
# The shim template below is the template of record (it used to live in
# infra-manager's installer; the phonebook source and its tooling moved to
# this repo). The shim resolves paths at CALL time — re-run this script after
# main-branch updates to refresh it.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="${PHONEBOOK_INSTALL_DIR:-$REPO_ROOT}"
PYTHON="${PYTHON:-python3}"
SHIM_ONLY="${PHONEBOOK_SHIM_ONLY:-}"
BIN_DIR="${PHONEBOOK_BIN_DIR:-$HOME/.local/bin}"

MODULES=(leakguard phonebook rotator)  # dependency order — see note below
# Install order is dependency order, not alphabetical: leakguard is the bottom
# layer, phonebook depends on it, and rotator depends on both. Installing out of
# order makes pip try to resolve a sibling from PyPI, where it does not exist,
# and the install fails. Add new modules to the END of this list.

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
VENV="$DATA_HOME/phonebook/venv"

# ---------------------------------------------------------------------------
# Resolver shim (PAN-1090 F3) — template of record lives in this heredoc.
# ---------------------------------------------------------------------------
SHIM_MARKER='^# phonebook shim — env-override > cwd-aware > canonical resolver'

write_shim() {
  local target="$BIN_DIR/phonebook"
  mkdir -p "$BIN_DIR"
  # Replace only what is ours: a symlink, or a previous shim with our marker
  # line. Anything else is operator data — refuse rather than clobber.
  if [[ -e "$target" && ! -L "$target" ]]; then
    if ! head -n 2 "$target" 2>/dev/null | grep -q "$SHIM_MARKER"; then
      echo "ERROR: refusing to replace non-shim $target" >&2
      echo "       move it aside or set PHONEBOOK_BIN_DIR to another directory" >&2
      exit 1
    fi
  fi
  cat > "$target" <<'SHIM'
#!/usr/bin/env bash
# phonebook shim — env-override > cwd-aware > canonical resolver (PAN-1090 F3).
# Template of record: pandadevops/phonebook scripts/install-phonebook.sh.
#
# Resolution priority (first non-empty wins per field):
#   1. $PHONEBOOK_MANIFEST / $PHONEBOOK_DOC / $PHONEBOOK_TOOLS env vars
#      — explicit operator override; bypasses both cwd-aware and canonical.
#   2. cwd-aware: current worktree's copies if it belongs to the same repo as
#      $PB_MAIN (default ~/infra-manager; the common-dir check rules out
#      unrelated repos that merely share the filename).
#   3. canonical main-checkout fallback.
#
# Safety nets (stderr only — never fail the command, never print secret
# material; comparisons use git object IDs, never file contents):
#   - resolved TOOLS lacks phonebook/cli.py (vendor-stripped canonical copy or
#     unpopulated submodule) → fall back to the standalone source checkout.
#   - the cwd-aware worktree copy is behind the main checkout's HEAD, or dirty
#     against its own HEAD → loud STALE warning with the env-var pin hint.
#
# Re-run scripts/install-phonebook.sh after main-branch updates to refresh.

PB_MAIN="${PHONEBOOK_MAIN_REPO:-$HOME/infra-manager}"
PB_FALLBACK_TOOLS="${PHONEBOOK_FALLBACK_TOOLS:-$HOME/phonebook/tools}"

_pb_stale() { # <wt> <relpath> <pin-var> <pin-path>
  local wt="$1" rel="$2" pin_var="$3" pin_path="$4"
  local wt_blob main_blob file_blob last behind main_head
  wt_blob=$(git -C "$wt" rev-parse "HEAD:$rel" 2>/dev/null || true)
  main_blob=$(git -C "$PB_MAIN" rev-parse "HEAD:$rel" 2>/dev/null || true)
  file_blob=$(git -C "$wt" hash-object -- "$wt/$rel" 2>/dev/null || true)
  if [ -n "$wt_blob" ] && [ -n "$main_blob" ] && [ "$wt_blob" != "$main_blob" ]; then
    last=$(git -C "$wt" log -1 --format=%cs -- "$rel" 2>/dev/null || true)
    main_head=$(git -C "$PB_MAIN" rev-parse HEAD 2>/dev/null || true)
    behind=$(git -C "$wt" rev-list --count "HEAD..${main_head:-HEAD}" -- "$rel" 2>/dev/null || true)
    echo "[phonebook] STALE: worktree $rel is behind main (${behind:-?} commit(s), last sync ${last:-unknown}); set $pin_var=$pin_path to pin canonical" >&2
  elif [ -n "$wt_blob" ] && [ -n "$file_blob" ] && [ "$file_blob" != "$wt_blob" ]; then
    echo "[phonebook] worktree $rel has uncommitted changes (differs from its own HEAD); canonical copy: $pin_path" >&2
  fi
}

# Layer 3: canonical defaults (vendor/ submodule carries the phonebook source).
TOOLS="$PB_MAIN/vendor/phonebook/tools"
MANIFEST="$PB_MAIN/secrets-manifest.yaml"
DOC="$PB_MAIN/docs/security/PHONEBOOK.md"
TOOLS_SRC="canonical"; MANIFEST_SRC="canonical"; DOC_SRC="canonical"

# Layer 2: cwd-aware — a worktree of the same repo serves its own copies.
if command -v git >/dev/null 2>&1; then
  wt=$(git rev-parse --show-toplevel 2>/dev/null || true)
  if [ -n "$wt" ] && [ -f "$wt/secrets-manifest.yaml" ] && [ -f "$wt/tools/phonebook/cli.py" ]; then
    cur_abs=$(cd "$wt" 2>/dev/null && git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)
    main_abs=$(cd "$PB_MAIN" 2>/dev/null && git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)
    if [ -n "$cur_abs" ] && [ -n "$main_abs" ] && [ "$cur_abs" = "$main_abs" ]; then
      TOOLS="$wt/tools"; TOOLS_SRC="worktree"
      MANIFEST="$wt/secrets-manifest.yaml"; MANIFEST_SRC="worktree"
      DOC="$wt/docs/security/PHONEBOOK.md"; DOC_SRC="worktree"
    fi
  fi
fi

# Layer 1: env-var override — applied LAST so it wins over everything above.
# Per-field override; setting one does NOT clear the others.
[ -n "${PHONEBOOK_TOOLS:-}" ] && { TOOLS="$PHONEBOOK_TOOLS"; TOOLS_SRC="env"; }
[ -n "${PHONEBOOK_MANIFEST:-}" ] && { MANIFEST="$PHONEBOOK_MANIFEST"; MANIFEST_SRC="env"; }
[ -n "${PHONEBOOK_DOC:-}" ] && { DOC="$PHONEBOOK_DOC"; DOC_SRC="env"; }
LAYER="canonical"
if [ -n "${PHONEBOOK_TOOLS:-}${PHONEBOOK_MANIFEST:-}${PHONEBOOK_DOC:-}" ]; then
  LAYER="env-override"
elif [ "$TOOLS_SRC" = "worktree" ]; then
  LAYER="worktree"
fi

# Staleness audit of the FINAL selection — warnings only, git object IDs only.
# Explicit env overrides are the operator's pin and are never second-guessed.
if command -v git >/dev/null 2>&1; then
  if [ "$MANIFEST_SRC" = "worktree" ]; then
    _pb_stale "$wt" secrets-manifest.yaml PHONEBOOK_MANIFEST "$PB_MAIN/secrets-manifest.yaml"
  fi
  if [ "$DOC_SRC" = "worktree" ]; then
    _pb_stale "$wt" docs/security/PHONEBOOK.md PHONEBOOK_DOC "$PB_MAIN/docs/security/PHONEBOOK.md"
  fi
  if [ "$TOOLS_SRC" = "worktree" ]; then
    # Code staleness: worktree phonebook code that differs from main HEAD is a
    # vendor snapshot — prefer the standalone source checkout when present,
    # keeping the worktree tools on PYTHONPATH for the repo's other modules.
    wt_code=$(git -C "$wt" rev-parse "HEAD:tools/phonebook/cli.py" 2>/dev/null || true)
    main_code=$(git -C "$PB_MAIN" rev-parse "HEAD:tools/phonebook/cli.py" 2>/dev/null || true)
    file_code=$(git -C "$wt" hash-object -- "$wt/tools/phonebook/cli.py" 2>/dev/null || true)
    if [ -f "$PB_FALLBACK_TOOLS/phonebook/cli.py" ] \
       && { [ -z "$wt_code" ] || [ "$wt_code" != "$main_code" ] \
            || { [ -n "$file_code" ] && [ "$file_code" != "$wt_code" ]; }; }; then
      echo "[phonebook] worktree phonebook code is stale vs main; running the $PB_FALLBACK_TOOLS copy (set PHONEBOOK_TOOLS=$wt/tools to force the worktree copy)" >&2
      PB_SECONDARY_TOOLS="$TOOLS"
      TOOLS="$PB_FALLBACK_TOOLS"; TOOLS_SRC="standalone-fallback"
    fi
  fi
fi

# Source-bearing check: the resolved TOOLS must actually contain the CLI, or
# python dies with "No module named phonebook.cli" (vendor-stripped canonical
# copy, unpopulated submodule). Fall back to the standalone source checkout;
# quiet by default (surface only with PHONEBOOK_VERBOSE=1; provenance still
# recorded for `phonebook doctor`). An explicit PHONEBOOK_TOOLS override is
# the operator's choice and is left untouched (fails loud).
if [ "$TOOLS_SRC" != "env" ] && [ ! -f "$TOOLS/phonebook/cli.py" ]; then
  if [ -f "$PB_FALLBACK_TOOLS/phonebook/cli.py" ]; then
    TOOLS="$PB_FALLBACK_TOOLS"; TOOLS_SRC="standalone-fallback"
    echo "[phonebook] resolved tools are source-stripped; falling back to $PB_FALLBACK_TOOLS" >&2
  fi
fi
if [ ! -f "$TOOLS/phonebook/cli.py" ]; then
  echo "No module named phonebook.cli (missing $TOOLS/phonebook/cli.py)" >&2
  exit 1
fi

# Pin to a python that supports PEP 604 + datetime.UTC + f-string backslash
# (Apple /usr/bin/python3 = 3.9, which is missing all three).
# Resolution: first py3.11+ (or PHONEBOOK_MIN_PYTHON) with pyyaml on this list
# wins. The venv python is probed FIRST (full install puts pyyaml + leakguard
# + phonebook there); distro paths cover bare container installs.
PY=""
VENV="${PHONEBOOK_VENV:-${XDG_DATA_HOME:-$HOME/.local/share}/phonebook/venv}"
VENV_PY="$VENV/bin/python"
for cand in "$VENV_PY" \
            /Library/Frameworks/Python.framework/Versions/3.15/bin/python3 \
            /Library/Frameworks/Python.framework/Versions/3.14/bin/python3 \
            /Library/Frameworks/Python.framework/Versions/3.13/bin/python3 \
            /Library/Frameworks/Python.framework/Versions/3.12/bin/python3 \
            /Library/Frameworks/Python.framework/Versions/3.11/bin/python3 \
            /opt/homebrew/bin/python3.15 \
            /opt/homebrew/bin/python3.14 \
            /opt/homebrew/bin/python3.13 \
            /opt/homebrew/bin/python3.12 \
            /opt/homebrew/bin/python3.11 \
            /usr/local/bin/python3.15 \
            /usr/local/bin/python3.14 \
            /usr/local/bin/python3.13 \
            /usr/local/bin/python3.12 \
            /usr/local/bin/python3.11 \
            /usr/local/bin/python3; do
  if [ -x "$cand" ] && "$cand" -c 'import os,sys,yaml; min_v=tuple(int(x) for x in os.environ.get("PHONEBOOK_MIN_PYTHON","3.11").split(".")[:2]); sys.exit(0 if sys.version_info>=min_v else 1)' 2>/dev/null; then
    PY="$cand"; break
  fi
done
[ -z "$PY" ] && PY=python3   # last-ditch fallback (will fail loud on incompatible)

PB_PATH="$TOOLS"
[ -n "${PB_SECONDARY_TOOLS:-}" ] && PB_PATH="$PB_PATH:$PB_SECONDARY_TOOLS"

# Provenance for `phonebook doctor` (value-free: layer tags + paths only).
PHONEBOOK_RESOLVE_LAYER="$LAYER" \
PHONEBOOK_RESOLVE_TOOLS_SOURCE="$TOOLS_SRC" \
PHONEBOOK_RESOLVED_TOOLS="$TOOLS" \
PHONEBOOK_RESOLVED_MANIFEST="$MANIFEST" \
PHONEBOOK_RESOLVED_DOC="$DOC" \
exec env PYTHONPATH="$PB_PATH${PYTHONPATH:+:$PYTHONPATH}" \
  "$PY" -m phonebook.cli \
  --manifest "$MANIFEST" \
  --phonebook "$DOC" \
  "$@"
SHIM
  chmod +x "$target"
  echo "shim written: $target"
}

want_shim() {
  if [ -n "$SHIM_ONLY" ]; then
    return 0
  fi
  case "${PHONEBOOK_WRITE_SHIM:-}" in
    1) return 0 ;;
    0) return 1 ;;
  esac
  # Auto: PAN-1090 host layout, or an existing shim being refreshed.
  if [ -d "$HOME/infra-manager" ]; then
    return 0
  fi
  if [ -f "$BIN_DIR/phonebook" ] && head -n 2 "$BIN_DIR/phonebook" 2>/dev/null | grep -q "$SHIM_MARKER"; then
    return 0
  fi
  return 1
}

if want_shim; then
  write_shim
  if [ -n "$SHIM_ONLY" ]; then
    echo "shim refreshed (shim-only mode: venv and console scripts untouched)"
    exit 0
  fi
fi

# --- full install: venv + console scripts -------------------------------------
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "ERROR: Python 3.11+ is required (selected interpreter: $PYTHON)" >&2
  exit 1
fi

if ! "$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "ERROR: Python 3.11+ is required" >&2
  exit 1
fi

for module in "${MODULES[@]}"; do
  if [[ ! -f "$INSTALL_DIR/tools/$module/pyproject.toml" ]]; then
    echo "ERROR: module '$module' not found at $INSTALL_DIR/tools/$module" >&2
    echo "       Set PHONEBOOK_INSTALL_DIR to a checkout containing tools/$module." >&2
    exit 1
  fi
done

mkdir -p "$(dirname -- "$VENV")" "$BIN_DIR"
"$PYTHON" -m venv "$VENV"
PIP_FLAGS=(--upgrade)
if [[ "${PHONEBOOK_EDITABLE:-1}" == "1" ]]; then
  PIP_FLAGS+=(--editable)
fi
for module in "${MODULES[@]}"; do
  "$VENV/bin/python" -m pip install "${PIP_FLAGS[@]}" "$INSTALL_DIR/tools/$module"
done
# MCP server extra (value-free tools over the CLI verbs). Best-effort: the
# phonebook CLI works without it; a failed mcp extra install is a warning.
"$VENV/bin/python" -m pip install --upgrade "mcp>=1.8,<2" \
  || echo "WARN: mcp extra install failed — phonebook-mcp unavailable (CLI unaffected)" >&2

# phonebook's bin entry: the resolver shim when installed (it needs the
# call-time path resolution the console script cannot do); otherwise the venv
# console script (portable install).
if ! want_shim; then
  ln -sfn "$VENV/bin/phonebook" "$BIN_DIR/phonebook"
fi
for script in secret-rotate phonebook-mcp; do
  if [[ -e "$BIN_DIR/$script" && ! -L "$BIN_DIR/$script" ]]; then
    echo "ERROR: refusing to replace non-symlink $BIN_DIR/$script" >&2
    exit 1
  fi
  ln -sfn "$VENV/bin/$script" "$BIN_DIR/$script"
done

"$BIN_DIR/phonebook" --help >/dev/null
"$BIN_DIR/phonebook" doctor >/dev/null
"$BIN_DIR/secret-rotate" --help >/dev/null
if [[ -x "$VENV/bin/phonebook-mcp" ]]; then
  "$VENV/bin/phonebook-mcp" --help >/dev/null
fi

echo "installed with $PYTHON from $INSTALL_DIR: ${MODULES[*]}"
echo "Ensure $BIN_DIR is on PATH."
