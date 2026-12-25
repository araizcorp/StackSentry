#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/stacksentry"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
VENV_DIR="$INSTALL_ROOT/venv"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 is required. Install it with: sudo apt install python3 python3-venv" >&2
  exit 1
fi

if ! python3 -m venv --help >/dev/null 2>&1; then
  echo "[!] python3-venv is required. Install it with: sudo apt install python3-venv" >&2
  exit 1
fi

mkdir -p "$INSTALL_ROOT" "$BIN_DIR"
python3 -m venv "$VENV_DIR"
"$VENV_DIR/bin/python" -m pip install --upgrade pip
"$VENV_DIR/bin/python" -m pip install "$PROJECT_DIR"
ln -sfn "$VENV_DIR/bin/stacksentry" "$BIN_DIR/stacksentry"

echo "[+] StackSentry installed: $BIN_DIR/stacksentry"
if [[ ":$PATH:" != *":$BIN_DIR:"* ]]; then
  echo "[i] Add this to your shell profile: export PATH=\"$BIN_DIR:\$PATH\""
fi

