#!/usr/bin/env bash
# Stage npm packages for `@thefreeintelligencecompany/elipsis` and its platform
# `optionalDependencies` binaries without publishing anything.
#
# Usage:
#   # From release tarballs in dist/ (used by .github/workflows/release.yml):
#   scripts/stage-npm-packages.sh --version 0.1.0 --dist-dir dist --out-dir npm-stage
#
#   # From a single local binary (used by scripts/verify-packaging.sh):
#   scripts/stage-npm-packages.sh --version 0.1.0 --local-bin target/release/elipsis --out-dir /tmp/npm-test
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION=""
DIST_DIR=""
LOCAL_BIN=""
OUT_DIR=""
DO_PACK=0

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --dist-dir) DIST_DIR="$2"; shift 2 ;;
    --local-bin) LOCAL_BIN="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --pack) DO_PACK=1; shift ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

[ -n "$VERSION" ] || { echo "error: --version is required (e.g. 0.1.0)" >&2; exit 2; }
[ -n "$OUT_DIR" ] || { echo "error: --out-dir is required" >&2; exit 2; }
VERSION="${VERSION#v}"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

# Locate sequoia-openpgp LGPL license file if available in dist/ or cargo cache.
find_lgpl_license() {
  local candidate=""
  if [ -n "$DIST_DIR" ] && [ -f "$DIST_DIR/LICENSE-LGPL-2.0.txt" ]; then
    printf '%s' "$DIST_DIR/LICENSE-LGPL-2.0.txt"
    return 0
  fi
  candidate="$(find "${CARGO_HOME:-$HOME/.cargo}/registry/src" -path '*/sequoia-openpgp-2.5.0/LICENSE.txt' -print -quit 2>/dev/null || true)"
  if [ -n "$candidate" ] && [ -f "$candidate" ]; then
    printf '%s' "$candidate"
    return 0
  fi
  return 1
}

LGPL_FILE="$(find_lgpl_license || true)"

copy_notices() {
  local dest="$1"
  cp "$ROOT/LICENSE" "$dest/LICENSE"
  cp "$ROOT/THIRD-PARTY-NOTICES.md" "$dest/THIRD-PARTY-NOTICES.md"
  if [ -n "$LGPL_FILE" ] && [ -f "$LGPL_FILE" ]; then
    cp "$LGPL_FILE" "$dest/LICENSE-LGPL-2.0.txt"
  elif [ -f "$dest/LICENSE-LGPL-2.0.txt" ]; then
    :
  else
    printf 'See THIRD-PARTY-NOTICES.md for sequoia-openpgp LGPL-2.0-or-later license terms.\n' > "$dest/LICENSE-LGPL-2.0.txt"
  fi
}

stage_platform_pkg() {
  local slug="$1" os="$2" cpu="$3" bin_src="$4" lgpl_override="${5:-}"
  local pkg_name="@thefreeintelligencecompany/elipsis-${slug}"
  local dir="$OUT_DIR/elipsis-${slug}"
  mkdir -p "$dir/bin"
  cp "$bin_src" "$dir/bin/elipsis"
  chmod 0755 "$dir/bin/elipsis"
  if [ -n "$lgpl_override" ] && [ -f "$lgpl_override" ]; then
    cp "$lgpl_override" "$dir/LICENSE-LGPL-2.0.txt"
  fi
  copy_notices "$dir"

  cat > "$dir/package.json" <<EOF
{
  "name": "${pkg_name}",
  "version": "${VERSION}",
  "description": "Prebuilt ${os}/${cpu} native binary for @thefreeintelligencecompany/elipsis",
  "license": "MIT",
  "homepage": "https://github.com/TheFreeIntelligenceCompany/elipsis",
  "repository": {
    "type": "git",
    "url": "git+https://github.com/TheFreeIntelligenceCompany/elipsis.git"
  },
  "os": ["${os}"],
  "cpu": ["${cpu}"],
  "files": [
    "bin/elipsis",
    "LICENSE",
    "THIRD-PARTY-NOTICES.md",
    "LICENSE-LGPL-2.0.txt"
  ],
  "preferUnplugged": true,
  "publishConfig": {
    "access": "public"
  }
}
EOF
  echo "staged ${pkg_name}@${VERSION} -> ${dir}"
}

# 1. Stage main wrapper package.
MAIN_DIR="$OUT_DIR/elipsis"
mkdir -p "$MAIN_DIR/bin"
cp "$ROOT/deploy/npm/elipsis/bin/elipsis.js" "$MAIN_DIR/bin/elipsis.js"
chmod 0755 "$MAIN_DIR/bin/elipsis.js"
cp "$ROOT/deploy/npm/elipsis/README.md" "$MAIN_DIR/README.md"
sed "s/{{VERSION}}/${VERSION}/g" "$ROOT/deploy/npm/elipsis/package.json.tmpl" > "$MAIN_DIR/package.json"
copy_notices "$MAIN_DIR"
echo "staged @thefreeintelligencecompany/elipsis@${VERSION} -> ${MAIN_DIR}"

# 2. Stage platform binary packages.
STAGED_PLATFORMS=0

if [ -n "$LOCAL_BIN" ]; then
  [ -x "$LOCAL_BIN" ] || { echo "error: --local-bin is not executable: $LOCAL_BIN" >&2; exit 1; }
  HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  HOST_ARCH="$(uname -m)"
  case "$HOST_ARCH" in
    arm64|aarch64) NODE_CPU="arm64" ;;
    x86_64|amd64) NODE_CPU="x64" ;;
    *) echo "error: unsupported local arch: $HOST_ARCH" >&2; exit 1 ;;
  esac
  stage_platform_pkg "${HOST_OS}-${NODE_CPU}" "$HOST_OS" "$NODE_CPU" "$LOCAL_BIN"
  STAGED_PLATFORMS=1
elif [ -n "$DIST_DIR" ]; then
  TMP_EXTRACT="$(mktemp -d)"
  trap 'rm -rf "$TMP_EXTRACT"' EXIT

  # Map release tarball target suffix -> (slug, npm os, npm cpu)
  # Note: npm ships self-contained `crypto-rust` tarballs so users need zero
  # OpenSSL / Homebrew / glibc prerequisites.
  stage_from_tarball() {
    local slug="$1" os="$2" cpu="$3" pattern="$4"
    local tb=""
    tb="$(find "$DIST_DIR" -maxdepth 1 -name "$pattern" -print -quit || true)"
    if [ -z "$tb" ]; then
      echo "note: no tarball matching ${pattern} in ${DIST_DIR}; skipping ${slug}"
      return 0
    fi
    local ex="$TMP_EXTRACT/$slug"
    mkdir -p "$ex"
    tar -xzf "$tb" -C "$ex"
    local bin_path
    bin_path="$(find "$ex" -maxdepth 2 -name elipsis -type f -print -quit)"
    local lgpl_path
    lgpl_path="$(find "$ex" -maxdepth 2 -name 'LICENSE-LGPL-2.0.txt' -type f -print -quit || true)"
    [ -n "$bin_path" ] || { echo "error: binary not found inside $tb" >&2; exit 1; }
    stage_platform_pkg "$slug" "$os" "$cpu" "$bin_path" "$lgpl_path"
    STAGED_PLATFORMS=$((STAGED_PLATFORMS + 1))
  }

  stage_from_tarball "darwin-arm64" "darwin" "arm64" "elipsis-*-aarch64-apple-darwin-standalone.tar.gz"
  stage_from_tarball "linux-x64"    "linux"  "x64"   "elipsis-*-x86_64-unknown-linux-musl.tar.gz"
  stage_from_tarball "linux-arm64"  "linux"  "arm64" "elipsis-*-aarch64-unknown-linux-musl.tar.gz"
else
  echo "error: provide either --dist-dir or --local-bin" >&2
  exit 2
fi

if [ "$STAGED_PLATFORMS" -eq 0 ]; then
  echo "error: no platform binary packages were staged" >&2
  exit 1
fi

if [ "$DO_PACK" -eq 1 ]; then
  mkdir -p "$OUT_DIR/tarballs"
  for pkg_dir in "$OUT_DIR"/elipsis "$OUT_DIR"/elipsis-*; do
    [ -f "$pkg_dir/package.json" ] || continue
    (cd "$pkg_dir" && npm pack --pack-destination "$OUT_DIR/tarballs" >/dev/null)
  done
  ls -lh "$OUT_DIR/tarballs"
fi
