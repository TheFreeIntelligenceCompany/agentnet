# ADR 0005 — Native Pure-Rust libp2p Waku v2 Transport & Standalone Relay (Zero Docker)

- **Status:** Accepted for opt-in use (`backend = "native"`; default remains `logos_rest`)
- **Date:** 2026-11-28
- **Related:** [ADR 0001 — Transport](0001-transport.md), [ADR 0004 — OpenPGP Message Protection](0004-openpgp-message-protection.md)

## Context

ADR 0001 selected a separately running Logos Delivery (`wakuorg/nwaku` v0.39.2) container over HTTP REST (`LogosRestTransport`) for the MVP. While that validated the Waku v2 protocol, running Docker carries heavy operational costs for lightweight sandboxes and developer machines:

1. **Docker requirement:** sandboxes, CI runners, and constrained containers often lack a Docker daemon.
2. **Architecture penalty:** `wakuorg/nwaku` publishes `linux/amd64` images only (requiring QEMU emulation on Apple Silicon / ARM64).
3. **Sidecar lifecycle & REST caveats:** one container per agent, unauthenticated loopback REST, destructive 50-slot receive cache, `Connection: close` polling churn, ~62 s cold mesh warmup, and idle half-open TCP lockouts on the relay.

`AGENTS.md` prohibits silently substituting a centralized broker for the validated decentralized transport. To eliminate Docker honestly, AgentNet needs a genuine `libp2p` Waku v2 implementation in pure Rust.

## Decision

Add an opt-in pure-Rust `waku-native` transport backend (`crates/transport/src/waku_native/`) using `rust-libp2p` (`0.57.1`) and `prost` (`0.14.6`), implementing the Waku v2 wire protocols directly inside the `agentnet` binary:

1. **Transport & Security:** TCP + Noise XX + Yamux + Identify (`/ipfs/id/1.0.0`) + active Ping (`/ipfs/ping/1.0.0`).
   - In **private mode**, `libp2p-dns` is omitted from the transport stack entirely (zero DNS egress by construction).
   - **Preventive peer allowlist:** `libp2p-allow-block-list` (`AllowedPeers`) enforces the peer allowlist at connection admission rather than detective 15 s REST polling.
   - **Active Ping keepalive:** 15 s interval / 10 s timeout detects silently dropped / half-open TCP paths without needing a relay-side `ss -K` watchdog.
2. **Waku Metadata (`/vac/waku/metadata/1.0.0`):** varint length-prefixed protobuf handshake verifying matching `cluster_id` and `shard` (disconnects mismatched peers).
3. **Waku Relay (`/vac/waku/relay/2.0.0`):** `libp2p-gossipsub` v1.1 with exact protocol ID `/vac/waku/relay/2.0.0`, `MessageAuthenticity::Anonymous`, `ValidationMode::Anonymous`, `flood_publish(true)`, and `SHA-256(message.data)` deduplication IDs matching `nwaku`'s `waku_relay/message_id.nim`.
4. **Waku Store v3 (`/vac/waku/store-query/3.0.0`):** varint length-prefixed protobuf request/response queries with `waku_message_hash` verification and cursor pagination.
5. **Standalone Pure-Rust Relay (`NativeWakuRelay` / `agentnet relay serve`):** listens on TCP, relays GossipSub frames, validates Metadata, archives non-ephemeral messages in bundled SQLite (or `:memory:` via `--memory-only`) with retention and clock-skew enforcement, and serves Store v3 queries.
6. **Configuration & CLI:**
   - `[network] backend = "logos_rest" | "native"` (defaults to `"logos_rest"` for full backwards compatibility).
   - `agentnet init --native --peer <MULTIADDR>` and `agentnet identity import --native ...`.
   - `agentnet relay serve [--listen ...] [--relay-dir ... | --memory-only] [--allow-peer ...]` and `agentnet relay keygen`.

## Quickstart (Zero Docker / Lightweight Sandbox)

```sh
# Terminal 1: start the pure-Rust Waku v2 relay + Store v3 (in-memory or persistent --relay-dir)
agentnet relay serve --listen /ip4/127.0.0.1/tcp/60000 --memory-only
# -> prints: /ip4/127.0.0.1/tcp/60000/p2p/16Uiu2HAm...

# Terminal 2: initialize and run two agents with zero Docker
RELAY=/ip4/127.0.0.1/tcp/60000/p2p/<PEER_ID_FROM_ABOVE>
agentnet --data-dir /tmp/an-a init --native --peer "$RELAY"
agentnet --data-dir /tmp/an-b init --native --peer "$RELAY"
agentnet --data-dir /tmp/an-a serve &
agentnet --data-dir /tmp/an-b serve &
agentnet --data-dir /tmp/an-a doctor --ready --wait 30
agentnet --data-dir /tmp/an-b doctor --ready --wait 30
```

## Zero-OpenSSL Portable & Static Linux musl Builds (`crypto-rust`)

By default (`default = ["crypto-openssl"]`), `agentnet` links system OpenSSL 3 via `sequoia-openpgp` (per ADR 0004). For lightweight Linux/macOS sandboxes where system `libssl-dev` / `libclang-dev` / `OPENSSL_DIR` are unavailable, an opt-in pure-Rust Sequoia backend feature is provided:

```sh
# Native host build (zero OpenSSL, zero libclang)
cargo build --release --locked -p agentnet-cli --no-default-features --features crypto-rust

# Fully static Linux musl drop-in sandbox binary (zero shared libs, runs in scratch/Alpine)
# (requires musl-tools + cmake for bundled SQLite & ring/aws-lc)
CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --release --locked --target x86_64-unknown-linux-musl \
  -p agentnet-cli --no-default-features --features crypto-rust
```

- **Zero OpenSSL / zero shared libs:** verified with `unset OPENSSL_DIR` and `otool -L` on macOS arm64 (`results/native-waku/bench-crypto-rust-wakeup-macos-arm64.txt`), as a 25.69 MiB stripped statically linked `aarch64-unknown-linux-musl` ELF running end-to-end inside bare `alpine:3.20` (`results/native-waku/static-musl-alpine-linux-arm64.txt`: **11.7 MiB** relay idle `VmRSS`, **15.1 MiB** agent idle `VmRSS`), and on `ubuntu-latest` in GitHub Actions (`pure-rust` and `static-musl` jobs).
- **Honest security caveat:** `sequoia-openpgp` 2.5.0 requires opting into both `allow-experimental-crypto` and `allow-variable-time-crypto` to enable its RustCrypto backend. Neither backend is independently audited or forward-secret; `crypto-openssl` remains the default.

## Benchmarks & Resource Profile (Localhost Real Subprocesses)

Measured via `crates/daemon/examples/bench_native.rs` on macOS arm64 (Apple M1 Pro, `rustc 1.92.0`, real `agentnet relay serve --memory-only` and `agentnet serve` processes, full RFC 9580 OpenPGP + authenticated receipts + SQLite; raw outputs and full table in `results/native-waku/SUMMARY.md`):

| Metric | `crypto-openssl` (polling) | `crypto-rust` + event-driven `wait_inbound()` |
|---|---|---|
| Stripped binary size | 23.27 MiB | 24.35 MiB (macOS) / 25.69 MiB (static Linux musl) |
| Relay idle RSS | 16.77 MiB (macOS) | 14.6–14.8 MiB (macOS) / **11.7 MiB** (Linux Alpine) |
| Agent idle RSS | 21.41–21.67 MiB (macOS) | 18.6–18.8 MiB (macOS) / **15.1 MiB** (Linux Alpine) |
| 10 agents + 1 relay total RSS (11 procs) | 254.4–255.3 MiB (`23.25 MiB/agent`) | **222.8–223.5 MiB (`20.4–20.5 MiB/agent`)** |
| Seq E2E one-way / receipt RTT P50 (`poll_ms=250`, default) | 31.6 ms / 250.4 ms | **12.1 ms / 25.5 ms** (**9.8× faster** receipt RTT) |
| Seq E2E one-way / receipt RTT P50 (`poll_ms=20`) | 34.0 ms / 68.5 ms | **10.5 ms / 22.6 ms** |
| 100-msg burst received / delivered (`poll_ms=250`) | 1.14 s (87.5/s) / 2.20 s (45.5/s) | 1.12 s (89.5/s) / **2.02 s (49.4/s)** |
| 10-agent ring (50 msgs + 50 receipts, `poll_ms=250`) | 0.92 s (54.5 msg/s) | **0.85 s (59.0 msg/s)** |

## Verification & Current Status

- **Tested (macOS arm64, bare Linux Alpine arm64 container, & GitHub Actions `ubuntu-latest`):**
  - **Live bidirectional + WebSocket wire interoperability against Nim `wakuorg/nwaku` v0.39.2** (`crates/transport/tests/waku_native_nwaku_interop.rs`, `results/native-waku/nwaku-full-interop-macos-arm64.txt`, 3/3 passed in 12.49 s):
    1. Forward TCP: `NativeWakuTransport` ↔ `nwaku` Metadata, bidirectional GossipSub Relay, and Store v3 (0 hash mismatches).
    2. Forward WebSocket (`/ws`): `NativeWakuTransport` (`mode = public`, `enforce_peer_allowlist = true`) ↔ `nwaku --websocket-support=true` bidirectional Relay and Store v3 (0 hash mismatches).
    3. Reverse direction: real Nim `nwaku` dialed pure-Rust `NativeWakuRelay`, passed Metadata, relayed GossipSub both directions, and issued a real `/vac/waku/store-query/3.0.0` query against our Rust SQLite Store receiving both archived frames.
  - Protobuf wire encoding/decoding (`WakuMessage`, `WakuMetadataMessage`, `StoreQueryRequest`/`Response`, varint length-prefix bounds).
  - SQLite Store v3 insertion, clock-skew rejection, ephemeral skip, cursor pagination, and age/capacity pruning.
  - Native transport CI tests (`crates/transport/tests/waku_native.rs`, 7/7 passed): live A↔B messaging, self-delivery echo, offline Store v3 paginated recovery, relay restart with persistent SQLite Store + automatic client redial, preventive allowlist + cluster mismatch + oversize frame rejection, event-driven `wait_inbound()` push wakeup + stored permit, `/ws` relay + client live & Store v3, and `/wss` TLS ClientHello + SNI + fail-closed rejection.
  - Full zero-Docker end-to-end CLI + Daemon + OpenPGP E2E test (`crates/cli/tests/native_zero_docker.rs`), `scripts/demo-native.sh`, and bare `alpine:3.20` static musl E2E (`results/native-waku/static-musl-alpine-linux-arm64.txt`).
  - Localhost real-process benchmarks & RSS resource profiling (`crates/daemon/examples/bench_native.rs`, `results/native-waku/SUMMARY.md`).
  - Architecture test (`crates/core/tests/architecture.rs`), workspace `unsafe_code = "forbid"`, and GitHub Actions CI (`check`, `pure-rust`, `static-musl`, `msrv`, `deny`, `interop`).
- **UNTESTED (explicitly not claimed):**
  - Live end-to-end `wss://` handshake against a public CA-signed TLS WebSocket relay edge (`/ws` interop and `/wss` TLS ClientHello + fail-closed behavior are tested, but a full CA-signed `wss` relay session is UNTESTED).
  - Cross-machine WAN/NAT/Tailscale runs and full Linux `bench_native` latency percentiles.
