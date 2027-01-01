#!/usr/bin/env sh
# TAKT One-Line Installer for Linux & macOS
# Usage: curl -fsSL https://raw.githubusercontent.com/marolinik/takt/main/install.sh | sh
set -eu

REPO="${TAKT_REPO:-marolinik/takt}"
VERSION="${TAKT_VERSION:-latest}"
INSTALL_DIR="${TAKT_INSTALL_DIR:-$HOME/.local/bin}"

if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then
  echo "ERROR: invalid TAKT_REPO '${REPO}' (expected owner/repo)" >&2
  exit 1
fi
if [ "$VERSION" != "latest" ] && ! printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "ERROR: invalid TAKT_VERSION '${VERSION}' (expected 'latest' or vX.Y.Z)" >&2
  exit 1
fi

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

if [ "$OS" = "Linux" ] && [ "$ARCH_TAG" = "aarch64" ]; then
  echo "ERROR: Prebuilt Linux aarch64 release archives are not published yet." >&2
  echo "Build from source instead: cargo install --git https://github.com/${REPO} --locked takt" >&2
  exit 1
fi

TARGET="${ARCH_TAG}-${OS_TAG}"
ARCHIVE="takt-${TARGET}.tar.gz"
mkdir -p "$INSTALL_DIR"

if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/${REPO}/releases/latest/download/${ARCHIVE}"
  SUM_URL="https://github.com/${REPO}/releases/latest/download/SHA256SUMS.txt"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/${ARCHIVE}"
  SUM_URL="https://github.com/${REPO}/releases/download/${VERSION}/SHA256SUMS.txt"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Installing TAKT (${TARGET}, version=${VERSION}) to ${INSTALL_DIR}..."
curl --proto '=https' --tlsv1.2 -fsSL "$URL" -o "${TMP_DIR}/${ARCHIVE}"
if ! curl --proto '=https' --tlsv1.2 -fsSL "$SUM_URL" -o "${TMP_DIR}/SHA256SUMS.txt"; then
  echo "ERROR: SHA256SUMS.txt could not be downloaded from ${SUM_URL}; refusing unverified install." >&2
  exit 1
fi

EXPECTED="$(awk -v f="${ARCHIVE}" '$2 == f || $2 == "*"f {print tolower($1); exit}' "${TMP_DIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED" ]; then
  echo "ERROR: no SHA-256 entry found for ${ARCHIVE} in SHA256SUMS.txt; refusing unverified install." >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
else
  echo "ERROR: neither sha256sum nor shasum found; cannot verify archive integrity." >&2
  exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "ERROR: SHA-256 mismatch for ${ARCHIVE}! Expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi
echo "SHA-256 verified (${ACTUAL})."

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
install -m 755 "${TMP_DIR}/takt" "${INSTALL_DIR}/takt"
echo "Installed: ${INSTALL_DIR}/takt"

case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add to PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac

echo "TAKT installed! Run 'takt studio' to launch TAKT Studio."
