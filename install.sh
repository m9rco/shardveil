#!/usr/bin/env sh
set -eu

REPO="${SHARDVEIL_REPO:-m9rco/shardveil}"
ROLE="both"
VERSION="latest"
PREFIX=""
LIBC="auto"

usage() {
  cat <<'EOF'
Usage: install.sh [options]
  --role <agent|s3|both>      Components to install (default: both)
  --version <vX.Y.Z|latest>   Release tag to install (default: latest)
  --prefix <dir>              Install prefix (default: ~/.local or /usr/local for root)
  --libc <auto|gnu|musl>      Linux libc variant (default: auto; prefers static musl on Alpine/musl systems)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --role) ROLE="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --libc) LIBC="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [ -z "$PREFIX" ]; then
  if [ "$(id -u)" -eq 0 ]; then
    PREFIX="/usr/local"
  else
    PREFIX="$HOME/.local"
  fi
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS" in
  darwin) OS="macos" ;;
  linux) OS="linux" ;;
  *) echo "Unsupported OS: $OS" >&2; exit 1 ;;
esac
case "$ARCH" in
  arm64|aarch64) ARCH="aarch64" ;;
  x86_64|amd64) ARCH="x86_64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

SUFFIX=""
if [ "$OS" = "linux" ]; then
  case "$LIBC" in
    musl) SUFFIX="-musl" ;;
    gnu) SUFFIX="" ;;
    auto)
      if [ -f /etc/alpine-release ]; then
        SUFFIX="-musl"
      elif command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi musl; then
        SUFFIX="-musl"
      else
        SUFFIX=""
      fi
      ;;
    *) echo "Invalid --libc: $LIBC (expected auto, gnu, or musl)" >&2; exit 1 ;;
  esac
fi

ARCHIVE="shardveil-${OS}-${ARCH}${SUFFIX}.tar.gz"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ARCHIVE} from ${BASE_URL}..."
curl -fsSL --retry 3 "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL --retry 3 "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

EXPECTED="$(grep "  ${ARCHIVE}\$" "${TMP_DIR}/SHA256SUMS" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
  echo "Checksum entry for ${ARCHIVE} not found in SHA256SUMS" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "SHA256 mismatch for ${ARCHIVE}: expected ${EXPECTED}, got ${ACTUAL}" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
mkdir -p "${PREFIX}/bin"

install_bin() {
  BIN_NAME="$1"
  if [ ! -f "${TMP_DIR}/${BIN_NAME}" ]; then
    echo "Binary ${BIN_NAME} missing from archive" >&2
    exit 1
  fi
  cp "${TMP_DIR}/${BIN_NAME}" "${PREFIX}/bin/${BIN_NAME}.new"
  chmod 755 "${PREFIX}/bin/${BIN_NAME}.new"
  mv "${PREFIX}/bin/${BIN_NAME}.new" "${PREFIX}/bin/${BIN_NAME}"
  echo "Installed ${PREFIX}/bin/${BIN_NAME}"
}

case "$ROLE" in
  agent) install_bin shardveil ;;
  s3) install_bin shardveil-s3 ;;
  both)
    install_bin shardveil
    install_bin shardveil-s3
    ;;
  *) echo "Invalid --role: $ROLE" >&2; exit 1 ;;
esac
