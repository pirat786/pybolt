#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/Cargo.toml" ] && [ -d "$SCRIPT_DIR/crates/cli" ]; then
  cd "$SCRIPT_DIR"
  if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: cargo not found. Install Rust from https://rustup.rs/" >&2
    exit 1
  fi
  cargo install --path crates/stub --force
  cargo install --path crates/cli --force
  echo ""
  echo "Installed pybolt and pybolt-stub into Cargo bin directory."
  pybolt doctor
  exit 0
fi

REPO="${PYBOLT_REPO:-pirat786/pybolt}"

OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Linux) OS_TAG="linux" ;;
  Darwin) OS_TAG="macos" ;;
  *) echo "Unsupported OS: $OS" >&2; exit 1 ;;
esac
case "$ARCH" in
  x86_64|amd64) ARCH_TAG="x86_64" ;;
  arm64|aarch64) ARCH_TAG="aarch64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

ASSET="pybolt-${OS_TAG}-${ARCH_TAG}.tar.gz"
URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
BIN_DIR="${HOME}/.local/bin"
mkdir -p "$BIN_DIR"

TMP_TAR="$(mktemp)"
trap 'rm -f "$TMP_TAR"' EXIT

echo "Downloading PyBolt from $URL ..."
if curl -fsSL "$URL" -o "$TMP_TAR"; then
  tar -xzf "$TMP_TAR" -C "$BIN_DIR"
  chmod +x "$BIN_DIR/pybolt" "$BIN_DIR/pybolt-stub"
else
  if command -v cargo >/dev/null 2>&1; then
    echo "Prebuilt release not found; building from Git via cargo..."
    cargo install --git "https://github.com/${REPO}" pybolt-stub --force
    cargo install --git "https://github.com/${REPO}" pybolt --force
    pybolt doctor
    exit 0
  fi
  exit 1
fi

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo ""
    echo "Add $BIN_DIR to your PATH (e.g. in ~/.bashrc or ~/.zshrc):"
    echo "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    export PATH="$BIN_DIR:$PATH"
    ;;
esac

echo ""
echo "Installed pybolt and pybolt-stub to $BIN_DIR"
"$BIN_DIR/pybolt" doctor
