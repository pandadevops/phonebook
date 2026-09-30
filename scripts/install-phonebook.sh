#!/usr/bin/env bash
# Install this repo's Python modules for the current user.
#
# Usage:
#   bash scripts/install-phonebook.sh
#   PHONEBOOK_INSTALL_DIR=/path/to/checkout bash scripts/install-phonebook.sh
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="${PHONEBOOK_INSTALL_DIR:-$REPO_ROOT}"
PYTHON="${PYTHON:-python3}"

# Install order is dependency order, not alphabetical: leakguard is the bottom
# layer, phonebook depends on it, and rotator depends on both. Installing out of
# order makes pip try to resolve a sibling from PyPI, where it does not exist,
# and the install fails. Add new modules to the END of this list.
MODULES=(leakguard phonebook rotator)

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

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
BIN_DIR="${PHONEBOOK_BIN_DIR:-$HOME/.local/bin}"
VENV="$DATA_HOME/phonebook/venv"

mkdir -p "$(dirname -- "$VENV")" "$BIN_DIR"
"$PYTHON" -m venv "$VENV"
for module in "${MODULES[@]}"; do
  "$VENV/bin/python" -m pip install --upgrade "$INSTALL_DIR/tools/$module"
done

for script in phonebook secret-rotate; do
  if [[ -e "$BIN_DIR/$script" && ! -L "$BIN_DIR/$script" ]]; then
    echo "ERROR: refusing to replace non-symlink $BIN_DIR/$script" >&2
    exit 1
  fi
  ln -sfn "$VENV/bin/$script" "$BIN_DIR/$script"
done

"$BIN_DIR/phonebook" --help >/dev/null
"$BIN_DIR/secret-rotate" --help >/dev/null

echo "installed with $PYTHON from $INSTALL_DIR: ${MODULES[*]}"
echo "Ensure $BIN_DIR is on PATH."
