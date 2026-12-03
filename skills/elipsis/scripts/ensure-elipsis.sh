#!/bin/sh
# Locate an installed `elipsis` binary or install it cleanly without Docker.
#
# Resolution order:
#   1. $ELIPSIS_BIN (if set and executable)
#   2. `elipsis` on $PATH or in $HOME/.local/bin/elipsis
#   3. Prebuilt GitHub Release tarball (verified SHA-256 via scripts/install.sh)
#   4. Local source build via `cargo` (`--no-default-features --features crypto-rust`,
#      zero OpenSSL 3 headers required) if Rust >= 1.89 is installed
set -eu

REPO="${ELIPSIS_REPO:-TheFreeIntelligenceCompany/elipsis}"
INSTALL_DIR="${ELIPSIS_INSTALL_DIR:-$HOME/.local/bin}"

if [ -n "${ELIPSIS_BIN:-}" ] && [ -x "${ELIPSIS_BIN}" ]; then
  printf '%s\n' "${ELIPSIS_BIN}"
  exit 0
fi

if command -v elipsis >/dev/null 2>&1; then
  command -v elipsis
  exit 0
fi

if [ -x "${INSTALL_DIR}/elipsis" ]; then
  printf '%s\n' "${INSTALL_DIR}/elipsis"
  exit 0
fi

printf 'elipsis not found on PATH; attempting prebuilt release install...\n' >&2

if command -v curl >/dev/null 2>&1; then
  INSTALLER_URL="https://raw.githubusercontent.com/${REPO}/main/scripts/install.sh"
  TMP_INST="$(mktemp)"
  trap 'rm -f "$TMP_INST"' EXIT
  if curl -fsSL --proto '=https' --tlsv1.2 "${INSTALLER_URL}" -o "${TMP_INST}" 2>/dev/null; then
    if ELIPSIS_INSTALL_DIR="${INSTALL_DIR}" sh "${TMP_INST}" >&2 2>/dev/null && [ -x "${INSTALL_DIR}/elipsis" ]; then
      printf '%s\n' "${INSTALL_DIR}/elipsis"
      exit 0
    fi
  fi
fi

if command -v cargo >/dev/null 2>&1; then
  printf 'No published release found for this platform; building from source (crypto-rust, zero OpenSSL)...\n' >&2
  mkdir -p "${INSTALL_DIR}"
  TMP_SRC="$(mktemp -d)"
  trap 'rm -rf "$TMP_SRC"' EXIT
  git clone --depth 1 "https://github.com/${REPO}.git" "${TMP_SRC}/elipsis" >&2
  (
    cd "${TMP_SRC}/elipsis"
    cargo build --release --locked -p elipsis-cli --no-default-features --features crypto-rust >&2
    cp target/release/elipsis "${INSTALL_DIR}/elipsis"
    chmod 0755 "${INSTALL_DIR}/elipsis"
  )
  printf '%s\n' "${INSTALL_DIR}/elipsis"
  exit 0
fi

printf 'error: elipsis is not installed, no prebuilt release was reachable, and cargo is not available.\n' >&2
printf 'Install Rust 1.89+ (https://rustup.rs) or download a release binary from https://github.com/%s/releases\n' "${REPO}" >&2
exit 1
