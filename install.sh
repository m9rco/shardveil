#!/usr/bin/env sh
set -eu

REPO="${SHARDVEIL_REPO:-m9rco/shardveil}"
ROLE="agent"
VERSION="latest"
PREFIX=""
LIBC="auto"
INSTALL_COMPLETIONS=1
LOCAL_ARCHIVE=""

usage() {
  cat <<'EOF'
Usage: install.sh [options]
  --role <agent|s3|both>      Components to install (default: agent; use 'both' or 's3' for optional self-hosted shardveil-s3)
  --version <vX.Y.Z|latest>   Release tag to install (default: latest)
  --prefix <dir>              Install prefix (default: ~/.local or /usr/local for root)
  --libc <auto|gnu|musl>      Linux libc variant (default: auto; prefers static musl on Alpine/musl systems)
  --no-completions            Skip installing bash/zsh/fish shell completion scripts
  --local-archive <path>      Install from a local .tar.gz archive (offline / CI verification)
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --role) ROLE="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --libc) LIBC="$2"; shift 2 ;;
    --no-completions) INSTALL_COMPLETIONS=0; shift 1 ;;
    --local-archive) LOCAL_ARCHIVE="$2"; shift 2 ;;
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

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ -n "$LOCAL_ARCHIVE" ]; then
  if [ ! -f "$LOCAL_ARCHIVE" ]; then
    echo "Local archive not found: $LOCAL_ARCHIVE" >&2
    exit 1
  fi
  echo "Installing from local archive ${LOCAL_ARCHIVE}..."
  tar -xzf "$LOCAL_ARCHIVE" -C "$TMP_DIR"
else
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
fi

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

install_bin_optional() {
  BIN_NAME="$1"
  if [ -f "${TMP_DIR}/${BIN_NAME}" ]; then
    cp "${TMP_DIR}/${BIN_NAME}" "${PREFIX}/bin/${BIN_NAME}.new"
    chmod 755 "${PREFIX}/bin/${BIN_NAME}.new"
    mv "${PREFIX}/bin/${BIN_NAME}.new" "${PREFIX}/bin/${BIN_NAME}"
    echo "Installed ${PREFIX}/bin/${BIN_NAME}"
  fi
}

install_completions_for() {
  BIN_NAME="$1"
  BIN_PATH="${PREFIX}/bin/${BIN_NAME}"

  if [ "$(id -u)" -eq 0 ]; then
    BASH_DIR="${PREFIX}/share/bash-completion/completions"
    ZSH_DIR="${PREFIX}/share/zsh/site-functions"
    FISH_DIR="${PREFIX}/share/fish/vendor_completions.d"
  else
    BASH_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
    ZSH_DIR="${SHARDVEIL_ZSH_COMPLETION_DIR:-$HOME/.zfunc}"
    FISH_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions"
  fi

  mkdir -p "$BASH_DIR" "$ZSH_DIR" "$FISH_DIR"

  # Prefer pre-bundled completions from release archive; fall back to generating via installed binary.
  if [ -f "${TMP_DIR}/completions/${BIN_NAME}.bash" ]; then
    cp "${TMP_DIR}/completions/${BIN_NAME}.bash" "${BASH_DIR}/${BIN_NAME}"
  else
    "$BIN_PATH" completions bash > "${BASH_DIR}/${BIN_NAME}"
  fi

  if [ -f "${TMP_DIR}/completions/_${BIN_NAME}" ]; then
    cp "${TMP_DIR}/completions/_${BIN_NAME}" "${ZSH_DIR}/_${BIN_NAME}"
  else
    "$BIN_PATH" completions zsh > "${ZSH_DIR}/_${BIN_NAME}"
  fi

  if [ -f "${TMP_DIR}/completions/${BIN_NAME}.fish" ]; then
    cp "${TMP_DIR}/completions/${BIN_NAME}.fish" "${FISH_DIR}/${BIN_NAME}.fish"
  else
    "$BIN_PATH" completions fish > "${FISH_DIR}/${BIN_NAME}.fish"
  fi

  echo "Installed completions for ${BIN_NAME} (bash: ${BASH_DIR}/${BIN_NAME}, zsh: ${ZSH_DIR}/_${BIN_NAME}, fish: ${FISH_DIR}/${BIN_NAME}.fish)"
}

case "$ROLE" in
  agent)
    install_bin shardveil
    install_bin_optional shardveil-desktop
    [ "$INSTALL_COMPLETIONS" -eq 1 ] && install_completions_for shardveil
    ;;
  s3)
    install_bin shardveil-s3
    [ "$INSTALL_COMPLETIONS" -eq 1 ] && install_completions_for shardveil-s3
    ;;
  both)
    install_bin shardveil
    install_bin_optional shardveil-desktop
    install_bin shardveil-s3
    if [ "$INSTALL_COMPLETIONS" -eq 1 ]; then
      install_completions_for shardveil
      install_completions_for shardveil-s3
    fi
    ;;
  *) echo "Invalid --role: $ROLE" >&2; exit 1 ;;
esac

if [ "$INSTALL_COMPLETIONS" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
  ZSHRC="${HOME}/.zshrc"
  if [ -f "$ZSHRC" ] && ! grep -q '\.zfunc' "$ZSHRC" 2>/dev/null; then
    printf '\n# ShardVeil zsh completions\nfpath=("$HOME/.zfunc" $fpath)\nautoload -Uz compinit && compinit\n' >> "$ZSHRC"
    echo "Registered ~/.zfunc in ${ZSHRC}"
  fi
fi

echo "Done! Ensure ${PREFIX}/bin is on your PATH."
