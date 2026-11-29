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

1. **Transport & Security:** TCP + Noise XX + Yamux + Identify (`/ipfs/id/1.0.0`, `with_cache_size(0)` so remote addresses cannot steer private clients toward public IPs) + active Ping (`/ipfs/ping/1.0.0`).
   - In **private mode**, `libp2p-dns` and `libp2p-websocket` are omitted from the transport stack entirely (zero DNS egress by construction). In **public mode** (`mode = "public"`), `libp2p-dns` and `libp2p-websocket` (`ws`/`wss` over `rustls`/`ring`) are wired in.
   - **Preventive peer allowlist:** `libp2p-allow-block-list` (`AllowedPeers`) enforces the peer allowlist at connection admission rather than detective 15 s REST polling.
   - **Active Ping keepalive:** 10 s interval / 5 s timeout closes stale connections immediately on emitted `ping::Event(Err(_))` (since `libp2p-ping 0.48` already swallows the first failure internally), detecting silently dropped / half-open TCP paths on both client and relay in ~33 s without needing a relay-side `ss -K` watchdog (`results/native-waku/blackhole-iptables-linux-arm64.txt`).
2. **Waku Metadata (`/vac/waku/metadata/1.0.0`):** varint length-prefixed protobuf handshake verifying matching `cluster_id` and `shard` (disconnects mismatched peers and gates publishing / Store serving).
3. **Waku Relay (`/vac/waku/relay/2.0.0`):** `libp2p-gossipsub` v1.1 with exact protocol ID `/vac/waku/relay/2.0.0`, `MessageAuthenticity::Anonymous`, `ValidationMode::Anonymous`, `flood_publish(true)`, hub-relay `mesh_n = 256` / `mesh_n_high = 256` + explicit message validation, and `SHA-256(message.data)` deduplication IDs matching `nwaku`'s `waku_relay/message_id.nim`.
4. **Waku Store v3 (`/vac/waku/store-query/3.0.0`):** varint length-prefixed protobuf request/response queries with `waku_message_hash` verification and cursor pagination.
5. **Standalone Pure-Rust Relay (`NativeWakuRelay` / `agentnet relay serve`):** listens on TCP or WebSocket (`/ws`; rejects `/wss` so TLS terminates at a reverse proxy), enforces preventive `--allow-peer` on non-loopback addresses unless `--open` is passed, acquires an exclusive `--relay-dir` lock, relays validated GossipSub frames, validates Metadata, archives non-ephemeral messages on a dedicated SQLite worker thread (or RAM for `--memory-only`) with shard isolation, retention, and clock-skew enforcement, and serves Store v3 queries.
6. **Configuration & CLI:**
   - `[network] backend = "logos_rest" | "native"` (defaults to `"logos_rest"` for full backwards compatibility).
   - `agentnet init --native [--public-relay] --peer <MULTIADDR>` and `agentnet identity import --native ...`.
   - `agentnet relay serve [--listen ...] [--relay-dir ... | --memory-only] [--cluster-id ...] [--node-key-file ...] [--allow-peer ...] [--open] [--retention-seconds ...] [--retention-capacity ...]` and `agentnet relay keygen`. See [docs/native-transport.md](../native-transport.md) for full details.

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
# (requires musl-tools + cmake for bundled SQLite & ring)
CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --release --locked --target x86_64-unknown-linux-musl \
  -p agentnet-cli --no-default-features --features crypto-rust
```

- **Zero OpenSSL / zero shared libs:** verified with `unset OPENSSL_DIR` and `otool -L` on macOS arm64 (`results/native-waku/bench-crypto-rust-wakeup-macos-arm64.txt`), as a 25.69 MiB stripped statically linked `aarch64-unknown-linux-musl` ELF running end-to-end inside bare `alpine:3.20` (`results/native-waku/static-musl-alpine-linux-arm64.txt`: **11.7 MiB** relay idle `VmRSS`, **15.1 MiB** agent idle `VmRSS`), and on `ubuntu-latest` in GitHub Actions (`pure-rust` and `static-musl` jobs).
- **Honest security caveat:** `sequoia-openpgp` 2.5.0 requires opting into both `allow-experimental-crypto` and `allow-variable-time-crypto` to enable its RustCrypto backend. Neither backend is independently audited or forward-secret; `crypto-openssl` remains the default.

## Benchmarks & Resource Profile (Localhost Real Subprocesses)

Measured via `crates/daemon/examples/bench_native.rs` on macOS arm64 (Apple M1 Pro, `rustc 1.92.0`) and **native Linux `x86_64`** (Debian 13 VM, static `x86_64-unknown-linux-musl` binary; real `agentnet relay serve --memory-only` and `agentnet serve` processes, full RFC 9580 OpenPGP + authenticated receipts + SQLite; raw outputs and full tables in `results/native-waku/SUMMARY.md`):

| Metric | macOS arm64 `crypto-openssl` (polling) | macOS arm64 `crypto-rust` + `wait_inbound()` | **Linux x86_64 static musl `crypto-rust` + `wait_inbound()`** |
|---|---|---|---|
| Stripped binary size | 23.27 MiB | 24.35 MiB | **28.93 MiB** (`static-pie`, 0 `DT_NEEDED`; 25.69 MiB arm64 musl) |
| Relay idle RSS | 16.77 MiB | 14.6–14.8 MiB | **13.7 MiB** (11.7 MiB Alpine arm64) |
| Agent idle RSS | 21.41–21.67 MiB | 18.6–18.8 MiB | **17.5–17.6 MiB** (15.1 MiB Alpine arm64) |
| 10 agents + 1 relay total RSS (11 procs) | 254.4–255.3 MiB (`23.25 MiB/agent`) | 222.8–223.5 MiB (`20.4–20.5 MiB/agent`) | **202.3–202.6 MiB (`18.5 MiB/agent`)** |
| Seq E2E one-way / receipt RTT P50 (`poll_ms=250`, default) | 31.6 ms / 250.4 ms | 12.1 ms / 25.5 ms | **7.6 ms / 7.8 ms** (**32× faster** receipt RTT) |
| 100-msg burst received / delivered (`poll_ms=250`) | 1.14 s (87.5/s) / 2.20 s (45.5/s) | 1.12 s (89.5/s) / 2.02 s (49.4/s) | **0.25 s (404.9/s)** / **0.53 s (188.1/s)** (`0.38 s` / `262.5/s` at `20ms`) |
| 10-agent ring (50 msgs + 50 receipts, `poll_ms=250`) | 0.92 s (54.5 msg/s) | 0.85 s (59.0 msg/s) | **0.16 s (304.8 msg/s)** |
| 50-agent / 75-agent single-relay ring (macOS arm64) | — | **50 agents:** 250/250 in **5.23 s** (`47.8/s`, 24.4 MiB relay) / **75 agents:** 375/375 in **8.47 s** (`44.3/s`, 29.4 MiB relay, 1.50 GiB total for 76 procs) | — |

## Verification & Current Status

- **Tested (macOS arm64, bare Linux Alpine arm64 container, 4 real Instabox Linux x86_64 cloud VMs, & GitHub Actions `ubuntu-latest`):**
  - **4-VM / 21-agent real cloud E2E over public CA-signed `wss://`** (`results/instabox-e2e/SUMMARY.md`): single `28.93 MiB` static `x86_64-unknown-linux-musl` binary deployed across 4 cloud VMs (`an-relay`, `an-alice`, `an-bob`, `an-carol`) behind a real TLS-terminating `https://` proxy with strict `--allow-peer` and `--public-relay` — verified 20/20 cross-VM `wss://` OpenPGP RTT (`p50=197.3ms`), 25/25 offline Store v3 catch-up across a mid-flight persistent relay restart, fail-closed guards, quarantine, live `rotate-kem --revoke-previous`, signed HMAC-SHA256 webhooks, loopback HTTP MCP, opt-in discovery, `age` export/import + replay guard, `identity revoke` tombstone propagation, adversarial lock/cluster/shard/60 KiB checks, and a **21-agent 4-VM cloud swarm** (210/210 messages + 210 receipts, 0% loss, `24.8 MiB` relay `VmRSS`, `23.1–23.3 MiB` avg/agent).
  - **Real Linux kernel `iptables DROP` silent blackhole recovery** (`results/native-waku/blackhole-iptables-linux-arm64.txt`): bidirectional `iptables DROP` on an idle TCP connection across 3 isolated Linux containers detected and closed the half-open socket on BOTH client and relay in **33 s** (`0` established sockets on relay via `ss -tn`, no `ss -K` watchdog), auto-reconnected in `< 1 s` after lifting, and recovered 5/5 Store v3 messages + receipts in `1 s`.
  - **Hub-relay scale & resilience** (`results/native-waku/scale-50-75-agents-macos-arm64.txt`, `results/native-waku/resilience-ha-store-mcp-macos-arm64.txt`): 50-agent (250/250 in `5.23 s`) and 75-agent (375/375 in `8.47 s`) single-relay rings, 2-relay HA failover with live mid-stream kills + auto-redial, 150-message multi-page Store v3 catch-up (`5.44 s`), strict `--retention-capacity 20` eviction, and live MCP stdio E2E (`--embedded` and daemon-attached).
  - **Live bidirectional + WebSocket wire interoperability against Nim `wakuorg/nwaku` v0.39.2** (`crates/transport/tests/waku_native_nwaku_interop.rs`, `results/native-waku/nwaku-full-interop-macos-arm64.txt`, 3/3 passed in 12.49 s):
    1. Forward TCP: `NativeWakuTransport` ↔ `nwaku` Metadata, bidirectional GossipSub Relay, and Store v3 (0 hash mismatches).
    2. Forward WebSocket (`/ws`): `NativeWakuTransport` (`mode = public`, `enforce_peer_allowlist = true`) ↔ `nwaku --websocket-support=true` bidirectional Relay and Store v3 (0 hash mismatches).
    3. Reverse direction: real Nim `nwaku` dialed pure-Rust `NativeWakuRelay`, passed Metadata, relayed GossipSub both directions, and issued a real `/vac/waku/store-query/3.0.0` query against our Rust SQLite Store receiving both archived frames.
  - Protobuf wire encoding/decoding (`WakuMessage`, `WakuMetadataMessage`, `StoreQueryRequest`/`Response`, varint length-prefix bounds), SQLite Store v3 persistence/pagination/pruning/eviction/shard-isolation, and 11/11 native transport CI tests (`crates/transport/tests/waku_native.rs`, including 20-client hub fanout and 2-relay HA failover).
  - Full zero-Docker end-to-end CLI + Daemon + OpenPGP E2E test (`crates/cli/tests/native_zero_docker.rs`), `scripts/demo-native.sh`, and bare `alpine:3.20` static musl E2E (`results/native-waku/static-musl-alpine-linux-arm64.txt`).
  - Architecture test (`crates/core/tests/architecture.rs`), workspace `unsafe_code = "forbid"`, and GitHub Actions CI (`check`, `pure-rust`, `static-musl`, `msrv`, `deny`, `interop`).
- **UNTESTED (explicitly not claimed):**
  - Direct client-to-client NAT hole punching (clients dial relays; hole punching is not part of the architecture).
  - Hostile high-rate DoS flooding of a single bucket topic, third-party MCP hosts beyond `rmcp`/JSON-RPC harnesses, and shared public multi-shard Waku networks.
