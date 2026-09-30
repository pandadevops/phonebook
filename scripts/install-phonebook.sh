#!/usr/bin/env bash
# Install the phonebook Python package for the current user.
#
# Usage:
#   bash scripts/install-phonebook.sh
#   PHONEBOOK_INSTALL_DIR=/path/to/checkout bash scripts/install-phonebook.sh
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="${PHONEBOOK_INSTALL_DIR:-$REPO_ROOT/tools/phonebook}"
PYTHON="${PYTHON:-python3}"

if [[ ! -f "$INSTALL_DIR/pyproject.toml" ]]; then
  echo "ERROR: phonebook package not found at $INSTALL_DIR" >&2
  echo "       Set PHONEBOOK_INSTALL_DIR to a checkout containing tools/phonebook." >&2
  exit 1
fi

if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "ERROR: Python 3.11+ is required (selected interpreter: $PYTHON)" >&2
  exit 1
fi

if ! "$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "ERROR: Python 3.11+ is required" >&2
  exit 1
fi

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
BIN_DIR="${PHONEBOOK_BIN_DIR:-$HOME/.local/bin}"
VENV="$DATA_HOME/phonebook/venv"

mkdir -p "$(dirname -- "$VENV")" "$BIN_DIR"
"$PYTHON" -m venv "$VENV"
"$VENV/bin/python" -m pip install --upgrade "$INSTALL_DIR"
if [[ -e "$BIN_DIR/phonebook" && ! -L "$BIN_DIR/phonebook" ]]; then
  echo "ERROR: refusing to replace non-symlink $BIN_DIR/phonebook" >&2
  exit 1
fi
ln -sfn "$VENV/bin/phonebook" "$BIN_DIR/phonebook"

"$BIN_DIR/phonebook" --help >/dev/null

echo "phonebook installed with $PYTHON from $INSTALL_DIR"
echo "Ensure $BIN_DIR is on PATH."
