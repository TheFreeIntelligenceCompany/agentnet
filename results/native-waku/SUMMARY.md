# Native Rust Waku v2 Benchmark & Resource Profile

All measurements are **localhost, single-host real subprocesses** (not cross-machine WAN): `crates/daemon/examples/bench_native.rs` spawns real `target/release/agentnet relay serve --memory-only` and `target/release/agentnet serve` daemons communicating over `/vac/waku/relay/2.0.0` (libp2p TCP + Noise XX + Yamux + GossipSub) with full RFC 9580 OpenPGP encryption/signing/decryption, authenticated delivery receipts, and bundled SQLite persistence.

- **Host:** macOS arm64 (Apple M1 Pro, Darwin 25.6.0, `rustc 1.92.0`)
- **Date:** 2026-11-29
- **Raw outputs:**
  - `results/native-waku/bench-openssl-macos-arm64.txt` (default `crypto-openssl` backend)
  - `results/native-waku/bench-crypto-rust-macos-arm64.txt` (opt-in `crypto-rust` zero-OpenSSL backend)
- **Linux x86_64 / Linux arm64 runtime benchmarks:** **UNTESTED** (only build & tests verified on Linux CI).

## Side-by-side summary

| Metric | `crypto-openssl` (default, OpenSSL 3) | `crypto-rust` (opt-in, zero OpenSSL) |
|---|---|---|
| Binary size (unstripped) | 28.73 MiB (`30,129,616` B) | 29.98 MiB (`31,437,632` B) |
| Binary size (stripped) | 23.27 MiB (`24,398,472` B) | 24.36 MiB (`25,546,256` B) |
| Non-OS shared libs (`otool -L`) | `libssl.3.dylib`, `libcrypto.3.dylib` | None (OS frameworks/libc only) |
| Relay startup (warm / first run) | 9.1 ms / 1591.5 ms | 7.9 ms / 671.1 ms |
| Agent startup to `--ready` | 28.6–54.4 ms | 27.3–28.5 ms |
| Relay idle RSS | 16.77 MiB | 14.62–14.66 MiB |
| Agent idle RSS | 21.41–21.67 MiB | 18.64–18.84 MiB |
| Active RSS (100-msg burst) | relay 19.4–20.0 MiB, agent 24.7–25.1 MiB | relay 17.2–17.5 MiB, agent 21.9–22.2 MiB |
| 10 agents + 1 relay total RSS (11 procs) | 254.38–255.33 MiB (23.25 MiB/agent) | 224.14–224.81 MiB (20.37–20.50 MiB/agent) |
| Boot 10 agents to `--ready` | 0.61–0.82 s | 0.56 s |
| Seq E2E one-way (`poll_ms=250`, 30 msgs) | min 22.3 / p50 31.6 / p95 134.1 / p99 278.8 ms | min 17.8 / p50 29.1 / p95 37.6 / p99 38.3 ms |
| Seq E2E receipt RTT (`poll_ms=250`, 30 msgs) | min 241.7 / p50 250.4 / p95 395.4 / p99 456.9 ms | min 241.1 / p50 249.8 / p95 258.3 / p99 260.1 ms |
| Seq E2E one-way (`poll_ms=20`, 30 msgs) | min 15.0 / p50 34.0 / p95 67.3 / p99 72.6 ms | min 11.4 / p50 16.1 / p95 32.3 / p99 35.9 ms |
| Seq E2E receipt RTT (`poll_ms=20`, 30 msgs) | min 43.6 / p50 68.5 / p95 104.0 / p99 108.7 ms | min 32.1 / p50 41.9 / p95 59.8 / p99 60.0 ms |
| 100-msg burst B received (`poll_ms=250` / `20`) | 100/100 in 1.14 s (87.5/s) / 1.66 s (60.3/s) | 100/100 in 1.08 s (92.8/s) / 1.13 s (88.8/s) |
| 100-msg burst A delivered incl. receipts (`250` / `20`) | 100/100 in 2.20 s (45.5/s) / 2.61 s (38.3/s) | 100/100 in 2.19 s (45.7/s) / 2.13 s (46.8/s) |
| 10-agent concurrent ring (50 msgs + 50 receipts) | 50/50 in 0.91–0.92 s (54.5–55.2 msg/s) | 50/50 in 0.91–0.95 s (52.6–54.8 msg/s) |

## Observations & Honest Caveats

1. **Why receipt RTT at `poll_ms=250` clusters around ~250 ms:** The daemon's delivery loop wakes on `poll_interval_ms` (default 250 ms) to drain received frames and flush queued outbound messages/receipts. Lowering `poll_interval_ms = 20` drops P50 receipt RTT from ~250 ms to **41.9 ms** (`crypto-rust`) / **68.5 ms** (`crypto-openssl`) with zero message loss.
2. **Why `crypto-rust` uses ~2.8 MiB less RSS per process:** Dropping dynamic `libssl.3` + `libcrypto.3` removes their resident pages from each process; the embedded RustCrypto primitives add only `+1.09 MiB` to the stripped binary on disk (`24.36 MiB` vs `23.27 MiB`).
3. **Security caveat on `crypto-rust`:** `sequoia-openpgp 2.5.0`'s `crypto-rust` backend requires opting into both `allow-experimental-crypto` and `allow-variable-time-crypto`. Neither backend is independently audited or forward-secret; `crypto-rust` is intended for portable/zero-OpenSSL sandboxes and development environments, while `crypto-openssl` remains the default per ADR 0004.

## Reproducing

```sh
# Default (crypto-openssl)
export OPENSSL_DIR=$(brew --prefix openssl@3) # macOS
cargo build --release --locked -p agentnet-cli
cargo run --release --locked -p agentnet-daemon --example bench_native -- --poll-ms 250

# Pure-Rust zero-OpenSSL (crypto-rust)
unset OPENSSL_DIR
cargo build --release --locked -p agentnet-cli --no-default-features --features crypto-rust
cargo run --release --locked -p agentnet-daemon --example bench_native \
  --no-default-features --features crypto-rust -- --poll-ms 20
```
