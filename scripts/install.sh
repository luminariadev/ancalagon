#!/usr/bin/env bash
set -euo pipefail

REPO="luminariadev/ancalagon"
VERSION="${ANCALAGON_VERSION:-v0.1.0}"
INSTALL_DIR="${ANCALAGON_INSTALL_DIR:-$HOME/.local/bin}"
ALIAS_NAME="${ANCALAGON_ALIAS:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="${2:?missing version}"
      shift 2
      ;;
    --dir)
      INSTALL_DIR="${2:?missing directory}"
      shift 2
      ;;
    --alias)
      ALIAS_NAME="${2:?missing alias name}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: install.sh [--version v0.1.0] [--dir ~/.local/bin] [--alias bhaya]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

case "$OS" in
  linux|darwin) ;;
  *) echo "Unsupported OS: $OS (use install.ps1 on Windows)" >&2; exit 1 ;;
esac

PKG="ancalagon-${VERSION}-${OS}-${ARCH}"
TARBALL="${PKG}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

curl -fsSL "${BASE_URL}/${TARBALL}" -o "${TMP}/${TARBALL}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt"

(
  cd "$TMP"
  if command -v sha256sum >/dev/null 2>&1; then
    grep " ${TARBALL}\$" SHA256SUMS.txt | sha256sum -c -
  elif command -v shasum >/dev/null 2>&1; then
    grep " ${TARBALL}\$" SHA256SUMS.txt | shasum -a 256 -c -
  else
    echo "Neither sha256sum nor shasum found; aborting unverified install." >&2
    exit 1
  fi
)

tar -xzf "${TMP}/${TARBALL}" -C "$TMP"
mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP}/${PKG}/ancalagon" "${INSTALL_DIR}/ancalagon"
echo "Installed ancalagon -> ${INSTALL_DIR}/ancalagon"

if [ -n "$ALIAS_NAME" ]; then
  ln -sf "${INSTALL_DIR}/ancalagon" "${INSTALL_DIR}/${ALIAS_NAME}"
  echo "Created short CLI alias -> ${INSTALL_DIR}/${ALIAS_NAME}"
fi

"${INSTALL_DIR}/ancalagon" version
