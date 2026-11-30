#!/bin/sh
# Install prebuilt `elipsis` release binary from GitHub Releases with strict
# SHA-256 verification against SHA256SUMS.txt.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/TheFreeIntelligenceCompany/elipsis/main/scripts/install.sh | sh
#   ELIPSIS_VERSION=v0.1.0 ELIPSIS_INSTALL_DIR="$HOME/.local/bin" sh scripts/install.sh
#
# Offline / local verification mode:
#   sh scripts/install.sh --version v0.1.0 --from-dir ./dist --dir /tmp/install-test
set -eu

REPO="${ELIPSIS_REPO:-TheFreeIntelligenceCompany/elipsis}"
VERSION="${ELIPSIS_VERSION:-latest}"
INSTALL_DIR="${ELIPSIS_INSTALL_DIR:-$HOME/.local/bin}"
FROM_DIR=""
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --from-dir) FROM_DIR="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      printf 'error: unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Darwin)
      case "$arch" in
        arm64|aarch64) printf 'aarch64-apple-darwin-standalone' ;;
        *)
          printf 'error: unsupported macOS architecture: %s (Apple Silicon arm64 supported)\n' "$arch" >&2
          exit 1
          ;;
      esac
      ;;
    Linux)
      case "$arch" in
        x86_64|amd64) printf 'x86_64-unknown-linux-musl' ;;
        aarch64|arm64) printf 'aarch64-unknown-linux-musl' ;;
        *)
          printf 'error: unsupported Linux architecture: %s\n' "$arch" >&2
          exit 1
          ;;
      esac
      ;;
    *)
      printf 'error: unsupported OS: %s (Elipsis supports macOS and Linux)\n' "$os" >&2
      exit 1
      ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    printf 'error: neither sha256sum nor shasum is installed; cannot verify checksum\n' >&2
    exit 1
  fi
}

download() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    printf 'error: curl or wget is required\n' >&2
    exit 1
  fi
}

TARGET="$(detect_target)"

if [ -z "$FROM_DIR" ] && [ "$VERSION" = "latest" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] would query latest release for %s (target=%s, install_dir=%s)\n' "$REPO" "$TARGET" "$INSTALL_DIR"
    exit 0
  fi
  if ! command -v curl >/dev/null 2>&1; then
    printf 'error: curl is required to resolve latest release tag (or pass --version vX.Y.Z)\n' >&2
    exit 1
  fi
  VERSION="$(curl -fsSL --proto '=https' --tlsv1.2 "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' \
    | sed -n '1p')"
  if [ -z "$VERSION" ]; then
    printf 'error: could not resolve latest release tag from GitHub (has v0.1.0 been released yet?)\n' >&2
    exit 1
  fi
fi

ARCHIVE="elipsis-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

if [ "$DRY_RUN" -eq 1 ]; then
  printf '[dry-run] version=%s target=%s archive=%s install_dir=%s\n' "$VERSION" "$TARGET" "$ARCHIVE" "$INSTALL_DIR"
  exit 0
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ -n "$FROM_DIR" ]; then
  [ -f "$FROM_DIR/$ARCHIVE" ] || { printf 'error: archive not found: %s/%s\n' "$FROM_DIR" "$ARCHIVE" >&2; exit 1; }
  [ -f "$FROM_DIR/SHA256SUMS.txt" ] || { printf 'error: SHA256SUMS.txt not found in %s\n' "$FROM_DIR" >&2; exit 1; }
  cp "$FROM_DIR/$ARCHIVE" "$WORK/$ARCHIVE"
  cp "$FROM_DIR/SHA256SUMS.txt" "$WORK/SHA256SUMS.txt"
else
  printf 'Downloading %s...\n' "${BASE_URL}/${ARCHIVE}"
  download "${BASE_URL}/${ARCHIVE}" "$WORK/$ARCHIVE"
  download "${BASE_URL}/SHA256SUMS.txt" "$WORK/SHA256SUMS.txt"
fi

EXPECTED="$(awk -v f="$ARCHIVE" '$2 == f || $2 == ("*" f) { print $1; exit }' "$WORK/SHA256SUMS.txt")"
if [ -z "$EXPECTED" ]; then
  printf 'error: no checksum entry found for %s in SHA256SUMS.txt\n' "$ARCHIVE" >&2
  exit 1
fi

ACTUAL="$(sha256_file "$WORK/$ARCHIVE")"
if [ "$ACTUAL" != "$EXPECTED" ]; then
  printf 'error: SHA-256 checksum mismatch for %s!\n  expected: %s\n  actual:   %s\n' "$ARCHIVE" "$EXPECTED" "$ACTUAL" >&2
  exit 1
fi
printf 'Verified SHA-256: %s\n' "$ACTUAL"

tar -xzf "$WORK/$ARCHIVE" -C "$WORK"
EXTRACTED_DIR="$WORK/elipsis-${VERSION}-${TARGET}"
[ -f "$EXTRACTED_DIR/elipsis" ] || { printf 'error: elipsis binary missing in archive\n' >&2; exit 1; }

mkdir -p "$INSTALL_DIR"
cp "$EXTRACTED_DIR/elipsis" "$INSTALL_DIR/elipsis"
chmod 0755 "$INSTALL_DIR/elipsis"

NOTICE_DIR="${INSTALL_DIR%/bin}/share/doc/elipsis"
if mkdir -p "$NOTICE_DIR" 2>/dev/null; then
  for f in LICENSE THIRD-PARTY-NOTICES.md LICENSE-LGPL-2.0.txt; do
    [ -f "$EXTRACTED_DIR/$f" ] && cp "$EXTRACTED_DIR/$f" "$NOTICE_DIR/$f"
  done
fi

printf 'Installed %s (%s)\n' "$INSTALL_DIR/elipsis" "$("$INSTALL_DIR/elipsis" --version)"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf 'Note: add %s to your PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac
