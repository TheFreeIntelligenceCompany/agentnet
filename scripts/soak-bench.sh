#!/usr/bin/env bash
set -euo pipefail

# Automated soak & idle-bandwidth benchmark wrapper for the native pure-Rust
# Waku v2 relay + Store v3 + N real SQLite Node agents.
#
# Defaults (local verification): 60 s total (15 s idle + 45 s active), 4 agents,
# 250 ms active cadence, writing results/soak/local-60s.json + results/soak/SUMMARY.md.
#
# Example 72-hour cloud VM soak (UNTESTED):
#   scripts/soak-bench.sh --duration-secs 259200 --agents 4 --idle-secs 300 \
#     --interval-ms 1000 --sample-secs 60 --out-dir results/soak-72h --json-name soak-72h.json

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ "$(uname -s)" == "Darwin" && -z "${OPENSSL_DIR:-}" ]]; then
  if command -v brew >/dev/null 2>&1; then
    OPENSSL_PREFIX="$(brew --prefix openssl@3 2>/dev/null || true)"
    if [[ -n "$OPENSSL_PREFIX" ]]; then
      export OPENSSL_DIR="$OPENSSL_PREFIX"
    fi
  fi
fi

if [[ $# -eq 0 ]]; then
  set -- \
    --duration-secs "${DURATION_SECS:-60}" \
    --agents "${AGENTS:-4}" \
    --idle-secs "${IDLE_SECS:-15}" \
    --interval-ms "${INTERVAL_MS:-250}" \
    --sample-secs "${SAMPLE_SECS:-5}" \
    --out-dir "${OUT_DIR:-results/soak}" \
    --json-name "${JSON_NAME:-local-60s.json}"
fi

exec cargo run --release --locked -p elipsis-daemon --example soak_native -- "$@"
