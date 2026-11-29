#!/usr/bin/env bash
# Zero-Docker two-agent local demo: starts a standalone pure-Rust Waku v2
# relay + Store v3 server (`agentnet relay serve --memory-only`), creates two
# native-backend agents (`agentnet init --native`), exchanges verified OpenPGP
# certificates, sends A -> B and a reply B -> A, prints delivered receipts, and
# cleans up everything on exit.
#
# Single host, loopback only. No Docker, no sidecar containers, no QEMU.
#
# Usage:   scripts/demo-native.sh
# Env:     AGENTNET_BIN   use this agentnet binary instead of target/release/agentnet
#          DEMO_KEEP=1    keep the temp directory on exit

set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${AGENTNET_BIN:-$ROOT/target/release/agentnet}"

WORK=""
PID_RELAY=""
PID_A=""
PID_B=""
OK=0
STAGE="starting"

log() { printf '[demo-native %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

die() {
  echo >&2
  echo "DEMO-NATIVE FAILED during: $STAGE" >&2
  echo "  $*" >&2
  exit 1
}

cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if [ "$OK" -ne 1 ] && [ -n "$WORK" ] && [ -d "$WORK" ]; then
    for f in "$WORK"/relay.log "$WORK"/a.serve.log "$WORK"/b.serve.log; do
      if [ -s "$f" ]; then
        echo "---- $(basename "$f") ----" >&2
        cat "$f" >&2
      fi
    done
  fi
  for pid in "$PID_A" "$PID_B" "$PID_RELAY"; do
    [ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null
  done
  for pid in "$PID_A" "$PID_B" "$PID_RELAY"; do
    [ -z "$pid" ] && continue
    for _ in 1 2 3 4 5; do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -KILL "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
  done
  if [ -n "$WORK" ] && [ -d "$WORK" ]; then
    if [ "${DEMO_KEEP:-0}" = 1 ]; then
      log "kept $WORK (contains secret keys of the disposable demo agents)"
    else
      rm -rf "$WORK"
    fi
  fi
  if [ "$OK" -eq 1 ]; then
    log "done"
    exit 0
  fi
  [ "$rc" -eq 0 ] && rc=1
  exit "$rc"
}
trap cleanup EXIT
trap 'echo "interrupted" >&2; exit 130' INT TERM

need() { command -v "$1" >/dev/null 2>&1 || die "missing prerequisite '$1': $2"; }
ag() { local dir=$1; shift; "$BIN" --data-dir "$dir" "$@"; }
inbox_has() { ag "$1" --json inbox 2>/dev/null | jq -e --arg id "$2" '.records[] | select(.message_id == $id)' >/dev/null; }
is_delivered() { ag "$1" --json status "$2" 2>/dev/null | jq -e '.state == "delivered"' >/dev/null; }

wait_for() {
  local desc=$1 limit=$2
  shift 2
  local start=$SECONDS
  while [ $((SECONDS - start)) -lt "$limit" ]; do
    if "$@" >/dev/null 2>&1; then
      log "ok: $desc (after $((SECONDS - start)) s)"
      return 0
    fi
    sleep 1
  done
  return 1
}

# 1. Prerequisites (zero Docker!)
STAGE="prerequisite checks"
need jq "install jq (e.g. 'brew install jq' or 'apt install jq')"
case "$(uname -s)" in Darwin | Linux) ;; *) die "unsupported OS $(uname -s): macOS and Linux only" ;; esac

# 2. Binary
STAGE="building the agentnet binary"
if [ ! -x "$BIN" ]; then
  need cargo "install Rust 1.89 or newer (https://rustup.rs) and a C compiler"
  if [ "$(uname -s)" = "Darwin" ] && [ -z "${OPENSSL_DIR:-}" ] && command -v brew >/dev/null 2>&1; then
    BREW_OSSL="$(brew --prefix openssl@3 2>/dev/null || true)"
    if [ -n "$BREW_OSSL" ] && [ -d "$BREW_OSSL" ]; then
      export OPENSSL_DIR="$BREW_OSSL"
      log "detected Homebrew OpenSSL 3 at $OPENSSL_DIR"
    fi
  fi
  log "building target/release/agentnet (first build takes a few minutes)..."
  (cd "$ROOT" && cargo build --release --locked -p agentnet-cli) || die "cargo build failed"
fi
log "using $("$BIN" --version) at $BIN (zero Docker)"

# 3. Start standalone pure-Rust Waku v2 relay + Store v3
STAGE="starting pure-Rust native Waku v2 relay"
WORK="$(mktemp -d /tmp/an-native.XXXXXX)" || die "cannot create temp directory"
"$BIN" --json relay serve --listen /ip4/127.0.0.1/tcp/0 --memory-only \
  >"$WORK/relay.json" 2>"$WORK/relay.log" &
PID_RELAY=$!
disown "$PID_RELAY" 2>/dev/null

for _ in $(seq 1 30); do
  [ -s "$WORK/relay.json" ] && break
  kill -0 "$PID_RELAY" 2>/dev/null || die "native relay exited early"
  sleep 0.2
done
[ -s "$WORK/relay.json" ] || die "native relay did not print its listen multiaddr"
RELAY_MADDR="$(jq -r '.multiaddrs[0]' "$WORK/relay.json")"
[ -n "$RELAY_MADDR" ] && [ "$RELAY_MADDR" != "null" ] || die "invalid relay startup JSON"
log "native relay listening at $RELAY_MADDR"

# 4. Initialize and start two native-backend agents
STAGE="initializing and starting two native agents"
A="$WORK/a"
B="$WORK/b"
ag "$A" init --native --peer "$RELAY_MADDR" >/dev/null || die "init A failed"
ag "$B" init --native --peer "$RELAY_MADDR" >/dev/null || die "init B failed"
A_ADDR="$(ag "$A" identity show --json | jq -r .agent_id)"
B_ADDR="$(ag "$B" identity show --json | jq -r .agent_id)"
log "agent A = $A_ADDR"
log "agent B = $B_ADDR"

RUST_LOG=info "$BIN" --data-dir "$A" serve >/dev/null 2>"$WORK/a.serve.log" &
PID_A=$!
RUST_LOG=info "$BIN" --data-dir "$B" serve >/dev/null 2>"$WORK/b.serve.log" &
PID_B=$!
disown "$PID_A" "$PID_B" 2>/dev/null

STAGE="waiting for both daemons to become ready"
ag "$A" doctor --ready --wait 30 >/dev/null || die "agent A did not become ready"
ag "$B" doctor --ready --wait 30 >/dev/null || die "agent B did not become ready"
log "both native agents ready (zero Docker sidecars)"

# 5. Exchange and verify OpenPGP public certificates
STAGE="exchanging and verifying certificates"
ag "$A" identity show --cert-only >"$WORK/a.cert"
ag "$B" identity show --cert-only >"$WORK/b.cert"
ag "$A" contact add "@$WORK/b.cert" --expect "$B_ADDR" --alias b >/dev/null || die "A contact add failed"
ag "$B" contact add "@$WORK/a.cert" --expect "$A_ADDR" --alias a >/dev/null || die "B contact add failed"
sleep 1

# 6. Send A -> B and B -> A
STAGE="sending A -> B"
MID1="$(ag "$A" send "$B_ADDR" 'hello from native Rust agent A' --json | jq -r .message_id)" || die "send A -> B failed"
wait_for "B received $MID1" 30 inbox_has "$B" "$MID1" || die "B did not receive $MID1"
wait_for "A got authenticated receipt for $MID1" 30 is_delivered "$A" "$MID1" || die "A did not receive receipt"

STAGE="sending reply B -> A"
MID2="$(ag "$B" send "$A_ADDR" 'reply from native Rust agent B' --json | jq -r .message_id)" || die "send B -> A failed"
wait_for "A received $MID2" 30 inbox_has "$A" "$MID2" || die "A did not receive $MID2"
wait_for "B got authenticated receipt for $MID2" 30 is_delivered "$B" "$MID2" || die "B did not receive receipt"

echo
echo "=== A's inbox ==="
ag "$A" inbox
echo
echo "=== B's inbox ==="
ag "$B" inbox
echo
echo "=== status of A -> B ($MID1) ==="
ag "$A" status "$MID1"
echo
OK=1
log "success: zero-Docker native Rust Waku v2 exchange completed in ${SECONDS} s"
