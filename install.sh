#!/usr/bin/env sh
# TAKT One-Line Installer for Linux & macOS
# Usage: curl -fsSL https://raw.githubusercontent.com/marolinik/takt/main/install.sh | sh
set -eu

REPO="${TAKT_REPO:-marolinik/takt}"
VERSION="${TAKT_VERSION:-latest}"
INSTALL_DIR="${TAKT_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)  OS_TAG="unknown-linux-gnu" ;;
  Darwin) OS_TAG="apple-darwin" ;;
  *) echo "Unsupported OS: $OS (use install.ps1 on Windows)" >&2; exit 1 ;;
esac

case "$ARCH" in
  x86_64|amd64)  ARCH_TAG="x86_64" ;;
  arm64|aarch64) ARCH_TAG="aarch64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

TARGET="${ARCH_TAG}-${OS_TAG}"
mkdir -p "$INSTALL_DIR"

if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/${REPO}/releases/latest/download/takt-${TARGET}.tar.gz"
  SUM_URL="https://github.com/${REPO}/releases/latest/download/SHA256SUMS.txt"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/takt-${TARGET}.tar.gz"
  SUM_URL="https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS.txt"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Installing TAKT (${TARGET}) to ${INSTALL_DIR}..."
if curl -fsSL "$URL" -o "${TMP_DIR}/takt.tar.gz"; then
  if curl -fsSL "$SUM_URL" -o "${TMP_DIR}/SHA256SUMS.txt" 2>/dev/null; then
    EXPECTED="$(grep "takt-${TARGET}.tar.gz" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' || true)"
    if [ -n "$EXPECTED" ]; then
      ACTUAL="$(sha256sum "${TMP_DIR}/takt.tar.gz" 2>/dev/null | awk '{print $1}' || shasum -a 256 "${TMP_DIR}/takt.tar.gz" | awk '{print $1}')"
      if [ "$EXPECTED" != "$ACTUAL" ]; then
        echo "SHA256 mismatch! Expected ${EXPECTED}, got ${ACTUAL}" >&2
        exit 1
      fi
      echo "SHA256 verified."
    fi
  fi
  tar -xzf "${TMP_DIR}/takt.tar.gz" -C "$TMP_DIR"
  install -m 755 "${TMP_DIR}/takt" "${INSTALL_DIR}/takt"
  echo "Installed: ${INSTALL_DIR}/takt"
else
  echo "Prebuilt binary not available yet; falling back to local Rust build (cargo)..."
  command -v cargo >/dev/null 2>&1 || { echo "Install Rust via https://rustup.rs first." >&2; exit 1; }
  cargo install --git "https://github.com/${REPO}.git" --locked takt
fi

case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac

echo "TAKT installed! Run 'takt studio' to launch TAKT Studio."
