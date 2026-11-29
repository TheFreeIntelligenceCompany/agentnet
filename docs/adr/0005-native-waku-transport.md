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

## Zero-OpenSSL Portable Build (`crypto-rust`)

By default (`default = ["crypto-openssl"]`), `agentnet` links system OpenSSL 3 via `sequoia-openpgp` (per ADR 0004). For lightweight Linux/macOS sandboxes where system `libssl-dev` / `libclang-dev` / `OPENSSL_DIR` are unavailable, an opt-in pure-Rust Sequoia backend feature is provided:

```sh
cargo build --release --locked -p agentnet-cli --no-default-features --features crypto-rust
```

- **Zero OpenSSL linkage:** verified with `unset OPENSSL_DIR` and `otool -L` on macOS arm64 (`results/native-waku/bench-crypto-rust-macos-arm64.txt`) and compiled/tested on bare `ubuntu-latest` without `libssl-dev` or `libclang-dev` in GitHub Actions (`pure-rust` job).
- **Honest security caveat:** `sequoia-openpgp` 2.5.0 requires opting into both `allow-experimental-crypto` and `allow-variable-time-crypto` to enable its RustCrypto backend. Neither backend is independently audited or forward-secret; `crypto-openssl` remains the default.

## Benchmarks & Resource Profile (Localhost Real Subprocesses)

Measured via `crates/daemon/examples/bench_native.rs` on macOS arm64 (Apple M1 Pro, `rustc 1.92.0`, real `agentnet relay serve --memory-only` and `agentnet serve` processes, full RFC 9580 OpenPGP + authenticated receipts + SQLite; raw outputs and full table in `results/native-waku/SUMMARY.md`):

| Metric | `crypto-openssl` (default) | `crypto-rust` (zero OpenSSL) |
|---|---|---|
| Stripped binary size | 23.27 MiB | 24.36 MiB |
| Relay idle RSS | 16.77 MiB | 14.62–14.66 MiB |
| Agent idle RSS | 21.41–21.67 MiB | 18.64–18.84 MiB |
| 10 agents + 1 relay total RSS (11 procs) | 254.4–255.3 MiB (`23.25 MiB/agent`) | 224.1–224.8 MiB (`20.4–20.5 MiB/agent`) |
| Warm startup (relay / agent ready / 10 agents) | 9.1 ms / 28.6–54.4 ms / 0.61–0.82 s | 7.9 ms / 27.3–28.5 ms / 0.56 s |
| Seq E2E one-way / receipt RTT P50 (`poll_ms=250`) | 31.6 ms / 250.4 ms | 29.1 ms / 249.8 ms |
| Seq E2E one-way / receipt RTT P50 (`poll_ms=20`) | 34.0 ms / 68.5 ms | 16.1 ms / 41.9 ms |
| 100-msg burst received / delivered (`poll_ms=250`) | 1.14 s (87.5/s) / 2.20 s (45.5/s) | 1.08 s (92.8/s) / 2.19 s (45.7/s) |
| 10-agent ring (50 msgs + 50 receipts) | 0.91–0.92 s (54.5–55.2 msg/s) | 0.91–0.95 s (52.6–54.8 msg/s) |

## Verification & Current Status

- **Tested (macOS arm64 & GitHub Actions `ubuntu-latest`):**
  - **Live wire interoperability against Nim `wakuorg/nwaku` v0.39.2** (`crates/transport/tests/waku_native_nwaku_interop.rs`, macOS arm64 against local Docker `nwaku` v0.39.2): `NativeWakuTransport` (`rust-libp2p` 0.57.1) completed `/vac/waku/metadata/1.0.0` handshake with `nwaku`, published frames over `/vac/waku/relay/2.0.0` received by both `nwaku`'s REST API and a second `NativeWakuTransport` with identical `transport_id`, received frames published via `nwaku` REST live over GossipSub, and queried `/vac/waku/store-query/3.0.0` directly against `nwaku`'s Store with 0 hash mismatches (5.95 s).
  - Protobuf wire encoding/decoding (`WakuMessage`, `WakuMetadataMessage`, `StoreQueryRequest`/`Response`, varint length-prefix bounds).
  - SQLite Store v3 insertion, clock-skew rejection, ephemeral skip, cursor pagination, and age/capacity pruning.
  - Native transport integration tests (`crates/transport/tests/waku_native.rs`): live A↔B messaging, self-delivery echo, offline Store v3 paginated recovery, relay restart with persistent SQLite Store + automatic client redial, preventive allowlist blocking an unauthorized peer, cluster mismatch rejection, oversize frame rejection.
  - Full zero-Docker end-to-end CLI + Daemon + OpenPGP E2E test (`crates/cli/tests/native_zero_docker.rs`) and `scripts/demo-native.sh` (verified under both `crypto-openssl` and `crypto-rust`).
  - Localhost real-process benchmarks & RSS resource profiling (`crates/daemon/examples/bench_native.rs`, `results/native-waku/SUMMARY.md`).
  - Architecture test (`crates/core/tests/architecture.rs`), workspace `unsafe_code = "forbid"`, and GitHub Actions CI (`cargo deny`, MSRV 1.89 build, fmt, clippy, tests, rPGP interop, and zero-OpenSSL `pure-rust` job).
- **UNTESTED (explicitly not claimed):**
  - Live `nwaku` client dialling `NativeWakuRelay` (reverse direction; only `NativeWakuTransport` ↔ `nwaku` relay/Store was tested).
  - Live WebSocket (`ws`/`wss`) dialing against a real TLS/WebSocket relay edge (`libp2p-websocket` is wired into public mode and compiles, but live `wss` interop is UNTESTED).
  - Cross-machine WAN/NAT/Tailscale runs and Linux runtime benchmarks.
