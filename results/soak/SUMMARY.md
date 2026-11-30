# Native Rust Waku v2 Soak & Idle-Bandwidth Benchmark

> **Scope & Honesty Notice:** This report records a **localhost macos aarch64 60 s soak run** (in-process `NativeWakuRelay` + 4 real `NativeWakuTransport`/`Node` SQLite agents on loopback). A **48–72 hour multi-host cloud VM soak is UNTESTED**; reproduce on a dedicated VM with:
> ```bash
> scripts/soak-bench.sh --duration-secs 259200 --agents 4 --idle-secs 300 --interval-ms 1000 --out-dir results/soak-72h
> ```

## Run Metadata

| Field | Value |
|---|---|
| Timestamp (UTC) | `2026-11-30T16:10:36Z` |
| Environment | localhost macos aarch64 (`macos/aarch64`) |
| Raw JSON | [`local-60s.json`](./local-60s.json) |
| Configured duration | 60 s (15 s idle + 45 s active) |
| Actual elapsed (incl. drain) | 60.11 s |
| Agents | 4 (`NativeWakuTransport` + `Node` + SQLite WAL) |
| Active cadence | 1 message every 250 ms (ring topology) |
| Relay `/healthz` | 200 OK (`peer_id=16Uiu2HAmGcuLH725HiCwuJDkmuUcHAsLrxTyq9BJg7gaNHb24R6G`) |

## Idle-Window Measurement (15.01 s, zero messages sent)

| Metric | Value |
|---|---|
| GossipSub frames delta | 0 |
| Store v3 queries delta | 4 |
| Store archive rows delta | 0 |
| Store archive bytes delta | 0 B (0.00 B/s) |
| SQLite disk bytes delta (relay + agents) | 16480 B |
| Process RSS (start -> end) | 21.25 MiB -> 19.67 MiB |
| Open FDs (start -> end) | 35 -> 35 |

## Active Soak Delivery & Latency

| Metric | Value |
|---|---|
| Messages sent | 180 |
| Authenticated receipts delivered | 180 |
| Messages lost | 0 |
| Failed / expired | 0 |
| Delivery RTT min / p50 / p95 / p99 / max | 18.3 ms / 41.6 ms / 82.8 ms / 136.5 ms / 332.4 ms |

## Resource & Relay `/metrics` Totals

| Metric | Value |
|---|---|
| Process RSS (initial / peak / final / growth) | 21.28 MiB / 26.45 MiB / 26.44 MiB / +5.16 MiB |
| Open FDs (initial / peak / final) | 35 / 36 / 35 |
| Relay SQLite DB+WAL+SHM final | 5361240 B (5235.6 KiB) |
| Agents SQLite DB+WAL+SHM final (total across 4) | 18950976 B (18506.8 KiB) |
| `elipsis_relay_connected_peers` | 4 |
| `elipsis_relay_gossipsub_frames_total` | 362 |
| `elipsis_relay_gossipsub_rate_limited_total` | 0 |
| `elipsis_relay_store_queries_total` | 52 |
| `elipsis_relay_store_rate_limited_total` | 0 |
| `elipsis_relay_store_rows` | 362 |
| `elipsis_relay_store_bytes` | 811604 B |
| `elipsis_relay_store_evictions_total` | 0 |
| `elipsis_relay_uptime_seconds` | 61 s |
