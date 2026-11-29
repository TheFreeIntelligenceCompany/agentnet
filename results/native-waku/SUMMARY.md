# Native Rust Waku v2 Benchmark, Scale, Cloud `wss://`, Blackhole & Interop Summary

All `bench_native` measurements below are **localhost, single-host real subprocesses** (`crates/daemon/examples/bench_native.rs` spawning real `agentnet relay serve --memory-only` and `agentnet serve` daemons over `/vac/waku/relay/2.0.0` with full RFC 9580 OpenPGP encryption/signing/decryption, authenticated receipts, and bundled SQLite persistence). Real multi-VM cloud `wss://` tests are clearly separated in Section 4, and the real Linux kernel `iptables DROP` silent blackhole test is in Section 5.

- **Date:** 2026-11-29
- **Raw evidence files:**
  - `results/native-waku/bench-openssl-macos-arm64.txt` — macOS arm64, `crypto-openssl` (pre-`wait_inbound` polling baseline)
  - `results/native-waku/bench-crypto-rust-macos-arm64.txt` — macOS arm64, `crypto-rust` (pre-`wait_inbound` polling baseline)
  - `results/native-waku/bench-crypto-rust-wakeup-macos-arm64.txt` — macOS arm64, `crypto-rust` **with event-driven `wait_inbound()` wakeup**
  - `results/native-waku/bench-crypto-rust-wakeup-linux-x86_64.txt` — **native Linux `x86_64`** (Debian 13 VM, kernel `6.18.60-instabox`), static `x86_64-unknown-linux-musl` `crypto-rust` + `wait_inbound()`
  - `results/native-waku/static-musl-alpine-linux-arm64.txt` — bare `alpine:3.20` Linux arm64 E2E + Linux `/proc/<pid>/status` `VmRSS` with a 100% statically linked `aarch64-unknown-linux-musl` binary
  - `results/native-waku/nwaku-full-interop-macos-arm64.txt` — live 3-way wire interop against real Nim `wakuorg/nwaku` v0.39.2 (forward TCP, forward WebSocket `/ws`, and reverse `nwaku` → `NativeWakuRelay` + Rust Store v3)
  - `results/native-waku/scale-50-75-agents-macos-arm64.txt` — **50-agent and 75-agent single-relay scale runs** after aligning hub-relay `mesh_n`/`mesh_n_high` with the 256-connection limit
  - `results/native-waku/resilience-ha-store-mcp-macos-arm64.txt` — Multi-Relay HA failover (2 relays, live mid-stream kills + auto-redial), 150-msg multi-page Store v3 recovery, strict `--retention-capacity 20` eviction, and live MCP stdio E2E (`--embedded` + daemon-attached)
  - `results/native-waku/blackhole-iptables-linux-arm64.txt` — **real Linux kernel `iptables DROP` silent blackhole recovery** across 3 isolated Linux containers (`libp2p-ping` teardown on both ends at 33 s with zero `ss -K` watchdog, `< 1 s` reconnect, `1 s` Store v3 catch-up)
  - `results/instabox-e2e/SUMMARY.md` — **4 real cloud Linux VMs (`x86_64`) over public CA-signed `wss://`** including 21-agent cross-VM swarm, relay restart, key rotation, signed webhook, HTTP MCP, discovery, `age` export/import, revocation, and adversarial checks

## 1. Localhost Release Benchmarks: macOS arm64 vs Native Linux x86_64

| Metric | macOS arm64 `crypto-openssl` (polling) | macOS arm64 `crypto-rust` + **`wait_inbound()`** | **Linux x86_64 static musl `crypto-rust` + `wait_inbound()`** |
|---|---|---|---|
| Stripped binary size | 23.27 MiB | 24.35 MiB | **28.93 MiB** (`static-pie`, 0 `DT_NEEDED`) |
| Non-OS shared libs | `libssl.3`, `libcrypto.3` | None | **None (100% static musl)** |
| Relay idle RSS | 16.77 MiB | 14.61–14.75 MiB | **13.67–13.72 MiB** (11.7 MiB Alpine arm64) |
| Agent idle RSS | 21.41–21.67 MiB | 18.56–18.78 MiB | **17.52–17.59 MiB** (15.1 MiB Alpine arm64) |
| 10 agents + 1 relay total RSS (11 procs) | 254.4–255.3 MiB (`23.25/agent`) | 222.8–223.5 MiB (`20.4–20.5/agent`) | **202.29–202.55 MiB (`18.47–18.48/agent`)** |
| Boot 10 agents to `--ready` | 0.61–0.82 s | 0.55 s | **0.31–0.32 s** |
| **Seq E2E one-way (`poll_ms=250`, default)** | p50 31.6 / p95 134.1 ms | p50 12.1 / p95 20.6 ms | **p50 7.6 / p95 8.7 ms** (min 6.7 ms) |
| **Seq E2E receipt RTT (`poll_ms=250`, default)** | p50 250.4 / p95 395.4 ms | p50 25.5 / p95 34.6 ms | **p50 7.8 / p95 9.0 ms** (**32× faster** vs polling) |
| Seq E2E one-way (`poll_ms=20`) | p50 34.0 / p95 67.3 ms | p50 10.5 / p95 12.4 ms | **p50 7.7 / p95 8.5 ms** |
| Seq E2E receipt RTT (`poll_ms=20`) | p50 68.5 / p95 104.0 ms | p50 22.6 / p95 25.4 ms | **p50 7.8 / p95 8.9 ms** |
| 100-msg burst B received (`poll_ms=250`) | 100/100 in 1.14 s (87.5/s) | 100/100 in 1.12 s (89.5/s) | **100/100 in 0.25 s (404.9 msg/s)** |
| 100-msg burst A delivered incl. receipts (`250` / `20`) | 2.20 s (45.5/s) | 2.02 s (49.4/s) | **0.53 s (188.1/s)** / **0.38 s (262.5/s)** |
| 10-agent ring (50 msgs + 50 receipts, `250`) | 50/50 in 0.92 s (54.5/s) | 50/50 in 0.85 s (59.0/s) | **50/50 in 0.16 s (304.8 msg/s)** |

## 2. Hub-Relay Multi-Agent Scale & Resilience (Localhost macOS arm64)

- **50-agent concurrent ring (250 OpenPGP msgs + 250 receipts on 1 relay):**
  - Before hub-relay mesh fix (`mesh_n_high = 12` pruning peers 13..50): `250/250` in `29.05 s` (`8.6 msg/s`), relay RSS `40.58 MiB`.
  - After aligning `is_relay` GossipSub mesh with the 256-connection limit (`mesh_n = 256`, `mesh_n_high = 256`, `results/native-waku/scale-50-75-agents-macos-arm64.txt`): boot 50 agents ready in **`3.21 s`**, **`250/250` delivered in `5.23 s` (`47.8 msg/s` — 5.6× faster)**, relay RSS **`24.44 MiB`**, avg/agent **`20.52 MiB`** (`1,050.4 MiB` total across 51 processes).
- **75-agent concurrent ring (375 OpenPGP msgs + 375 receipts on 1 relay, `results/native-waku/scale-50-75-agents-macos-arm64.txt`):**
  - Boot 75 agents ready in **`6.64 s`**, **`375/375` delivered in `8.47 s` (`44.3 msg/s`, 0% loss)**, total RSS across **76 processes**: **`1,539.5 MiB` (1.50 GiB)** — relay **`29.44 MiB`**, avg/agent **`20.13 MiB`**.
- **Resilience suite (`results/native-waku/resilience-ha-store-mcp-macos-arm64.txt`):**
  - **Multi-Relay HA Failover (2 relays):** both relays connected (`5/5` in `0.16 s`) → live kill of Relay 1 mid-stream (`10/10` delivered via Relay 2 in `3.14 s`, zero loss) → Relay 1 restarted and auto-redialed by both agents in `0.54 s` → live kill of Relay 2 (`10/10` delivered via Relay 1 in `7.90 s`, zero loss) → offline Store v3 catch-up on surviving Relay 1 (`10/10` in `0.11 s`).
  - **150-message multi-page Store v3 catch-up:** `150/150` encrypted OpenPGP messages recovered across multiple Store v3 pages + `150/150` authenticated receipts in **`5.44 s`**.
  - **Strict `--retention-capacity 20` eviction:** `20/35` strictly retained when both sender and recipient are offline, followed by immediate live delivery once online.
  - **Live MCP stdio E2E (`--embedded` + daemon-attached):** 15/15 tools listed with zero stdout pollution, full `add_contact` → `send_message` → `read_inbox` → `get_message_status` roundtrip in **`0.11 s`**, clean exit code `0` on stdin EOF for both modes.

## 3. Static Linux musl Binary in Bare `alpine:3.20` (`aarch64-unknown-linux-musl`)

Raw output in `results/native-waku/static-musl-alpine-linux-arm64.txt`:
- **Binary:** `25.69 MiB` stripped (`26,939,760` B), `ELF 64-bit LSB executable, ARM aarch64, statically linked` (`ldd`: `Not a valid dynamic program`).
- **Linux `VmRSS` (idle):** relay **`11.7 MiB`**, agent **`15.1 MiB`** (after bidirectional OpenPGP + receipts: relay **`11.9 MiB`**, agent **`15.5–15.6 MiB`**).
- **x86_64 static musl:** `28.93 MiB` stripped (`static-pie linked`, verified zero `PT_INTERP` and zero `DT_NEEDED` via `readelf`), smoke-tested on every PR in GitHub Actions (`static-musl` job) and deployed across 4 Instabox cloud VMs (Section 4).

## 4. Real 4-VM / 21-Agent Cloud E2E over Public CA-Signed `wss://` (Instabox Linux x86_64)

Full breakdown and raw logs in `results/instabox-e2e/SUMMARY.md`:
- **4 real cloud VMs** (`an-relay`, `an-alice`, `an-bob`, `an-carol`) running ONLY the single `28.93 MiB` static `x86_64-unknown-linux-musl` binary over public CA-signed `wss://:443` with strict `--allow-peer` and `--public-relay`.
- **Cross-VM `wss://` OpenPGP RTT (20/20):** `min=190.8ms`, **`p50=197.3ms`**, `p95=204.1ms`, `max=205.0ms`.
- **25/25 offline Store v3 catch-up across a mid-flight persistent `an-relay` restart** with automatic `wss://` redial and exact `45/45` inbox count.
- **Full feature verification over `wss://`:** fail-closed CLI guards, unauthorized peer rejection, quarantine (zero ack leak), live `rotate-kem --revoke-previous` + `contact.update`, triggers + signed HMAC-SHA256 webhook (`hmac_valid=true`, zero plaintext leak), loopback HTTP MCP (401/bearer), opt-in discovery advertise/withdraw, `age` export/import + replay guard + `--accept-rollback`, `identity revoke` tombstone propagation + send refusal, `--relay-dir` lock, wrong `cluster_id` rejection, shard archive isolation, and 60 KiB encrypted payload delivery / 70 KiB local rejection.
- **21-agent 4-VM cloud swarm over CA-signed `wss://`:** 7 agents per VM across 3 VMs + 1 relay VM, all 21 ready in `2.15 s`, **210/210** OpenPGP messages + **210/210** receipts delivered with **0% loss** in `15.23 s` (run prior to the hub-relay `mesh_n_high` fix); real Linux `VmRSS`: relay **`24.8 MiB`**, active agents **`23.1–23.3 MiB` avg**.

## 5. Real Linux Kernel `iptables DROP` Silent Blackhole Recovery (`aarch64`)

Raw output in `results/native-waku/blackhole-iptables-linux-arm64.txt` (3 isolated Linux containers on a private bridge network, `6.8.0-117-generic aarch64`, bidirectional `iptables -I INPUT/OUTPUT -j DROP` on an idle TCP connection — zero TCP RST/FIN):
- **Client stale-socket detection & close:** **`33 s`** (`connected_peers = 0`).
- **Relay stale-socket detection & close:** **`33 s`** (`closing stale relay connection after ping failure`; verified **`0` established TCP sockets** from the blackholed client via `ss -tn`, with **no `ss -K` watchdog**).
- **Recovery after lifting blackhole:** automatic redial & `ready` in **`< 1 s` (`heal+0s`)**; all **5/5** encrypted OpenPGP messages sent during the silent blackhole recovered via Store v3 + **5/5** authenticated receipts delivered in **`1 s` (`heal+1s`)**; post-blackhole live traffic resumed immediately.

## 6. Live Bidirectional & WebSocket Interop with Nim `wakuorg/nwaku` v0.39.2

Raw output: `results/native-waku/nwaku-full-interop-macos-arm64.txt` (all 3 tests passed in 12.49 s against `wakuorg/nwaku@sha256:cb4d14a22b8c5dad6ebfd86316c4fe33c4be8d68d48f155429c59117fc7c6b73`):
1. **Forward TCP:** `NativeWakuTransport` → `nwaku` TCP (Metadata, bidirectional Relay, Store v3, 0 hash mismatches).
2. **Forward WebSocket (`/ws`):** `NativeWakuTransport` (`mode = public`, `enforce_peer_allowlist = true`) → `nwaku --websocket-support=true` (bidirectional Relay + Store v3 over WebSocket, 0 hash mismatches).
3. **Reverse direction (`nwaku` → `NativeWakuRelay`):** real Nim `nwaku` dialed `NativeWakuRelay`, completed Metadata, relayed GossipSub both directions, and issued a real `/vac/waku/store-query/3.0.0` query against our Rust SQLite Store receiving both archived frames with matching `transport_id`s.

## Honest Caveats

- **Security caveat on `crypto-rust`:** `sequoia-openpgp 2.5.0`'s `crypto-rust` backend requires opting into both `allow-experimental-crypto` and `allow-variable-time-crypto`. Neither backend is independently audited or forward-secret; `crypto-openssl` remains the default per ADR 0004.
- **Remaining UNTESTED areas:** direct client-to-client NAT hole punching (clients dial relays; hole punching is not part of the architecture), hostile rate-flood DoS against a single bucket topic, third-party MCP hosts outside `rmcp`/JSON-RPC harnesses, and shared public multi-shard Waku networks.
