# Native Rust Waku v2 Benchmark, Static musl & Interop Summary

All benchmark measurements are **localhost, single-host real subprocesses** (not cross-machine WAN): `crates/daemon/examples/bench_native.rs` spawns real `target/release/agentnet relay serve --memory-only` and `target/release/agentnet serve` daemons communicating over `/vac/waku/relay/2.0.0` (libp2p TCP + Noise XX + Yamux + GossipSub) with full RFC 9580 OpenPGP encryption/signing/decryption, authenticated delivery receipts, and bundled SQLite persistence.

- **Date:** 2026-11-29
- **Raw evidence files:**
  - `results/native-waku/bench-openssl-macos-arm64.txt` — macOS arm64, `crypto-openssl` (pre-`wait_inbound` polling baseline)
  - `results/native-waku/bench-crypto-rust-macos-arm64.txt` — macOS arm64, `crypto-rust` (pre-`wait_inbound` polling baseline)
  - `results/native-waku/bench-crypto-rust-wakeup-macos-arm64.txt` — macOS arm64, `crypto-rust` **with event-driven `wait_inbound()` wakeup**
  - `results/native-waku/static-musl-alpine-linux-arm64.txt` — bare `alpine:3.20` Linux arm64 E2E + Linux `/proc/<pid>/status` `VmRSS` with a 100% statically linked `aarch64-unknown-linux-musl` binary
  - `results/native-waku/nwaku-full-interop-macos-arm64.txt` — live 3-way wire interop against real Nim `wakuorg/nwaku` v0.39.2 (forward TCP, forward WebSocket `/ws`, and reverse `nwaku` → `NativeWakuRelay` + Rust Store v3)

## 1. macOS arm64 Release Benchmarks (Apple M1 Pro, `rustc 1.92.0`)

| Metric | `crypto-openssl` (polling) | `crypto-rust` (polling) | `crypto-rust` + **`wait_inbound()`** |
|---|---|---|---|
| Binary size (stripped / unstripped) | 23.27 / 28.73 MiB | 24.36 / 29.98 MiB | 24.35 / 29.97 MiB |
| Non-OS shared libs (`otool -L`) | `libssl.3`, `libcrypto.3` | None | None |
| Relay idle RSS | 16.77 MiB | 14.62–14.66 MiB | 14.61–14.75 MiB |
| Agent idle RSS | 21.41–21.67 MiB | 18.64–18.84 MiB | 18.56–18.78 MiB |
| 10 agents + 1 relay total RSS (11 procs) | 254.4–255.3 MiB (`23.25/agent`) | 224.1–224.8 MiB (`20.4–20.5/agent`) | **222.8–223.5 MiB (`20.4–20.5/agent`)** |
| Boot 10 agents to `--ready` | 0.61–0.82 s | 0.56 s | **0.55 s** (`poll_ms=250`) |
| **Seq E2E one-way (`poll_ms=250`, default)** | p50 31.6 / p95 134.1 ms | p50 29.1 / p95 37.6 ms | **p50 12.1 / p95 20.6 ms** (min 6.1 ms) |
| **Seq E2E receipt RTT (`poll_ms=250`, default)** | p50 250.4 / p95 395.4 ms | p50 249.8 / p95 258.3 ms | **p50 25.5 / p95 34.6 ms** (**9.8× faster**) |
| Seq E2E one-way (`poll_ms=20`) | p50 34.0 / p95 67.3 ms | p50 16.1 / p95 32.3 ms | **p50 10.5 / p95 12.4 ms** |
| Seq E2E receipt RTT (`poll_ms=20`) | p50 68.5 / p95 104.0 ms | p50 41.9 / p95 59.8 ms | **p50 22.6 / p95 25.4 ms** |
| 100-msg burst B received (`poll_ms=250`) | 100/100 in 1.14 s (87.5/s) | 100/100 in 1.08 s (92.8/s) | 100/100 in 1.12 s (89.5/s) |
| 100-msg burst A delivered incl. receipts (`250`) | 100/100 in 2.20 s (45.5/s) | 100/100 in 2.19 s (45.7/s) | **100/100 in 2.02 s (49.4/s)** |
| 10-agent ring (50 msgs + 50 receipts, `250`) | 50/50 in 0.92 s (54.5/s) | 50/50 in 0.95 s (52.6/s) | **50/50 in 0.85 s (59.0/s)** |

## 2. Static Linux musl Binary in Bare `alpine:3.20` (`aarch64-unknown-linux-musl`)

Built with `CC_aarch64_unknown_linux_musl=musl-gcc cargo build --release --locked --target aarch64-unknown-linux-musl -p agentnet-cli --no-default-features --features crypto-rust`, then copied as a single file into a bare `alpine:3.20` container (zero OpenSSL, zero glibc, zero Rust, zero Docker; raw output in `results/native-waku/static-musl-alpine-linux-arm64.txt`):

- **Binary:** `25.69 MiB` stripped (`26,939,760` B; unstripped `35.38 MiB` / `37,103,360` B), `ELF 64-bit LSB executable, ARM aarch64, statically linked` (`ldd`: `Not a valid dynamic program`).
- **Linux `VmRSS` (idle):** relay **`11.7 MiB`** (`12,000 kB`), agent **`15.1 MiB`** (`15,424 kB`).
- **Linux `VmRSS` (after bidirectional OpenPGP + authenticated receipts):** relay **`11.9 MiB`** (`12,140 kB`), agent **`15.5–15.6 MiB`** (`15,884–15,972 kB`).
- **x86_64 static musl:** built, verified `statically linked`, and end-to-end smoke-tested on every PR in GitHub Actions (`static-musl` job).

## 3. Live Bidirectional & WebSocket Interop with Nim `wakuorg/nwaku` v0.39.2

Raw output: `results/native-waku/nwaku-full-interop-macos-arm64.txt` (all 3 tests passed in 12.49 s against `wakuorg/nwaku@sha256:cb4d14a22b8c5dad6ebfd86316c4fe33c4be8d68d48f155429c59117fc7c6b73`):

1. **Forward TCP:** `NativeWakuTransport` → `nwaku` TCP (`/vac/waku/metadata/1.0.0`, bidirectional `/vac/waku/relay/2.0.0`, `/vac/waku/store-query/3.0.0` with 0 hash mismatches).
2. **Forward WebSocket (`/ws`):** `NativeWakuTransport` (`mode = public`, `enforce_peer_allowlist = true`) → `nwaku --websocket-support=true` (bidirectional Relay + Store v3 over WebSocket, 0 hash mismatches).
3. **Reverse direction (`nwaku` → `NativeWakuRelay`):** real Nim `nwaku` dialed our pure-Rust `NativeWakuRelay`, completed Metadata, relayed GossipSub frames both directions through our Rust relay, and **issued a real `/vac/waku/store-query/3.0.0` query against our Rust SQLite Store** receiving both archived frames with matching `transport_id`s.

## Honest Caveats

- **Security caveat on `crypto-rust`:** `sequoia-openpgp 2.5.0`'s `crypto-rust` backend requires opting into both `allow-experimental-crypto` and `allow-variable-time-crypto`. Neither backend is independently audited or forward-secret; `crypto-openssl` remains the default per ADR 0004.
- **Live public CA-signed `wss` edge:** plain `/ws` is tested live against both `NativeWakuRelay` and `nwaku`, and `/wss` TLS ClientHello + SNI + fail-closed rejection is verified in CI (`crates/transport/tests/waku_native.rs`), while a live end-to-end handshake against a CA-signed `wss://` relay edge remains **UNTESTED**.
- **Linux latency benchmarks:** Linux static musl E2E + `VmRSS` are verified; full `bench_native` latency percentiles on Linux remain **UNTESTED**.
