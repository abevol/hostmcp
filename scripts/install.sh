#!/bin/sh
set -eu

REPO="abevol/hostmcp"
INSTALL_DIR="${HOSTMCP_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${HOSTMCP_VERSION:-}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Error: required command '$1' was not found." >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin)
    PLATFORM="apple-darwin"
    ;;
  Linux)
    PLATFORM="unknown-linux-gnu"
    ;;
  *)
    echo "Error: unsupported operating system '$OS'." >&2
    exit 1
    ;;
esac

case "$ARCH" in
  x86_64|amd64)
    TARGET_ARCH="x86_64"
    ;;
  arm64|aarch64)
    TARGET_ARCH="aarch64"
    ;;
  *)
    echo "Error: unsupported architecture '$ARCH'." >&2
    exit 1
    ;;
esac

TARGET="${TARGET_ARCH}-${PLATFORM}"

if [ -z "$VERSION" ]; then
  VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$VERSION" ]; then
    echo "Error: could not resolve latest release tag for ${REPO}." >&2
    exit 1
  fi
fi

case "$VERSION" in
  v*) TAG="$VERSION" ;;
  *) TAG="v$VERSION" ;;
esac

ARCHIVE="hostmcp-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

echo "Downloading ${ARCHIVE} (${TAG})..."
curl -fsSL -o "${TMPDIR}/${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"
curl -fsSL -o "${TMPDIR}/SHA256SUMS.txt" "${BASE_URL}/SHA256SUMS.txt"

EXPECTED="$(awk -v file="$ARCHIVE" '$2 == file || $2 == "*" file { print tolower($1); exit }' "${TMPDIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED" ]; then
  echo "Error: checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt." >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMPDIR}/${ARCHIVE}" | awk '{ print tolower($1) }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMPDIR}/${ARCHIVE}" | awk '{ print tolower($1) }')"
else
  echo "Error: neither sha256sum nor shasum is available for checksum verification." >&2
  exit 1
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "Error: SHA-256 verification failed for ${ARCHIVE}." >&2
  echo "  expected: ${EXPECTED}" >&2
  echo "  actual:   ${ACTUAL}" >&2
  exit 1
fi

tar -xzf "${TMPDIR}/${ARCHIVE}" -C "${TMPDIR}"
mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMPDIR}/hostmcp" "${INSTALL_DIR}/hostmcp"
if [ -f "${TMPDIR}/hostmcp-tsfunnel" ]; then
  install -m 0755 "${TMPDIR}/hostmcp-tsfunnel" "${INSTALL_DIR}/hostmcp-tsfunnel"
fi

echo "Installed hostmcp (${TAG}) to ${INSTALL_DIR}"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Note: add ${INSTALL_DIR} to your PATH to run 'hostmcp' directly." >&2
    ;;
esac
