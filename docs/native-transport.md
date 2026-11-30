# Native Pure-Rust Waku v2 Transport & Standalone Relay (`backend = "native"`)

Elipsis ships an opt-in, zero-Docker pure-Rust Waku v2 transport (`NativeWakuTransport`) and standalone relay/Store server (`NativeWakuRelay` / `elipsis relay serve`) implemented in `crates/transport/src/waku_native/` using `rust-libp2p` `0.57.1`, `libp2p-allow-block-list` `0.7.0`, `prost` `0.14.6`, and bundled SQLite (`rusqlite` `0.42.0`).

- **Decision record:** [ADR 0005](adr/0005-native-waku-transport.md)
- **Default backend:** `elipsis init` and `elipsis identity import` default to `backend = "native"` when `--node-url` is omitted (pass `--node-url <URL>` to configure `logos_rest`); omitting `network.backend` in an existing `elipsis.toml` still defaults to `"logos_rest"` for config backwards compatibility.
- **Wire interoperability:** speaks the exact Waku v2 libp2p wire protocols and interoperates bidirectionally with real Nim `wakuorg/nwaku` `v0.39.2` over TCP and WebSocket (`/ws`), including `nwaku` querying our Rust SQLite Store v3 (`results/native-waku/nwaku-full-interop-macos-arm64.txt`).

---

## 1. Architecture & Process Model

Unlike `backend = "logos_rest"` (which talks over unauthenticated loopback HTTP REST to one external `wakuorg/nwaku` container per agent), `backend = "native"` embeds the libp2p swarm directly inside `elipsis serve` (and `elipsis mcp --embedded`):

```text
  MCP host --stdio/HTTP--> elipsis serve (embedded NativeWakuTransport)
                               |
                               | libp2p TCP (+ DNS + ws/wss in public mode)
                               | Noise XX + Yamux + Identify + Ping + Metadata
                               | GossipSub (/vac/waku/relay/2.0.0) + Store v3
                               v
                  elipsis relay serve  (OR  wakuorg/nwaku v0.39.2)
                  (NativeWakuRelay + bundled SQLite Store v3)
```

Key architectural differences from `logos_rest`:
- **No sidecar container and no REST port:** eliminates `node_url`, unauthenticated loopback REST, HTTP `Connection: close` polling churn, and `nwaku`'s destructive 50-slot shared receive cache.
- **Event-driven delivery wakeup (`wait_inbound()`):** `NativeWakuTransport` signals `crates/core/src/node.rs` immediately via `tokio::sync::Notify` (with stored permit so wakeups between `poll()` and `wait_inbound()` are never lost), turning `delivery.poll_interval_ms` (default `250 ms`) into a fallback timer only.
- **Prompt recovery kick (`take_recovery_needed()`):** when `verified_peers` transitions `0 -> >=1` (initial connect or reconnect after outage) or when the live inbound queue overflows, `NativeWakuTransport` flags `recovery_needed = true` and wakes the delivery loop to run Store v3 catch-up immediately rather than waiting up to `history_sync_interval_s` (`15 s`).
- **Preventive peer allowlist (`libp2p-allow-block-list`):** enforced at libp2p connection admission (`AllowedPeers`), eliminating the detective 15 s polling window of `LogosRestTransport`.
- **Zero DNS egress by construction in private mode:** when `mode = "private"` (or TCP-only relay), `build_swarm()` omits `libp2p-dns` and `libp2p-websocket` from the transport stack entirely (`crates/transport/src/waku_native/behaviour.rs`).

---

## 2. Wire Protocols, Framing & Protobuf Limits

Implemented in `crates/transport/src/waku_native/proto.rs` and `crates/transport/src/waku_common.rs`:

| Protocol | Exact Protocol ID | Framing / Codec | Purpose |
|---|---|---|---|
| **Waku Relay** | `/vac/waku/relay/2.0.0` | GossipSub v1.1 (`MessageAuthenticity::Anonymous`, `ValidationMode::Anonymous`, `flood_publish(true)`) | Pubsub frame propagation on `/waku/2/rs/<cluster>/<shard>` |
| **Waku Metadata** | `/vac/waku/metadata/1.0.0` | Unsigned LEB128 varint length-prefixed protobuf | Cluster + shard verification handshake on connection open |
| **Waku Store v3** | `/vac/waku/store-query/3.0.0` | Unsigned LEB128 varint length-prefixed protobuf | Cursor-paginated offline history recovery & hash verification |
| **libp2p Identify** | `/ipfs/id/1.0.0` | Standard libp2p (`with_cache_size(0)`) | Agent version (`elipsis-native-client/<ver>` / `elipsis-native-relay/<ver>`); address cache disabled so remote peers cannot steer private clients toward public IPs |
| **libp2p Ping** | `/ipfs/ping/1.0.0` | 32-byte echo (`interval = 10 s`, `timeout = 5 s`) | Active half-open TCP / silent blackhole detection on both client and relay |

### Wire constants & bounds

- **Pubsub topic format:** `/waku/2/rs/<cluster_id>/<shard>` (currently single-shard only: `num_shards = 1`, `shard = 0`; `PUBLIC_PRESET_CLUSTER_IDS = [1, 2, 3, 16]` rejected in private and audited-public modes).
- **Content topic:** `MAX_CONTENT_TOPIC_LEN = 256` bytes; 4-segment grammar `/<app>/<ver>/<name>/<enc>` with `[A-Za-z0-9._-]`.
- **GossipSub message ID:** `SHA-256(message.data)` matching `nwaku`'s `waku_relay/message_id.nim`.
- **Waku deterministic message hash (`waku_message_hash`):** `SHA-256(pubsubTopic || payload || contentTopic || meta || timestamp_be64)`.
- **`WakuMessage` protobuf tags:** `1=payload`, `2=content_topic`, `3=version`, `10=timestamp` (`sint64` zigzag, strictly monotonic process-wide `next_timestamp_ns()`), `11=meta` (`MAX_WAKU_META_BYTES = 64`), `21=proof` (`None`; RLN not implemented), `31=ephemeral`.
- **`WakuMetadataMessage`:** encodes unpacked repeated `uint32` on tag `2` (`shards`) and accepts both unpacked tag `2` and packed tag `3` on decode.
- **Length-prefix codec limits (`VarintProtoCodec`):**
  - Varint length <= `10` bytes (u64 LEB128).
  - Pre-allocation capped at `len.min(64 KiB)` (`read_lp_proto`) to prevent OOM from spoofed length prefixes.
  - `MAX_METADATA_BYTES = 64 KiB`
  - `MAX_STORE_REQUEST_BYTES = 1 MiB`
  - `MAX_STORE_RESPONSE_BYTES = 16 MiB`

---

## 3. Connection Limits, Hub-Relay Mesh Tuning & Active Ping Blackhole Recovery

Defined in `crates/transport/src/waku_native/behaviour.rs`, `mod.rs`, and `relay.rs`:

| Parameter | Client (`NativeWakuTransport`) | Standalone Relay (`NativeWakuRelay`) |
|---|---|---|
| `max_pending_incoming` | `16` | `64` |
| `max_pending_outgoing` | `32` | `32` |
| `max_established_per_peer` | `4` | `4` |
| `max_established` | `64` | `256` |
| GossipSub `mesh_n_low` / `mesh_n` / `mesh_n_high` | `1` / `4` / `12` | `1` / `256` / `256` |
| GossipSub `heartbeat_interval` | `500 ms` | `500 ms` |
| GossipSub `validate_messages()` | Off (client validates on decode) | **On** (`Accept`/`Reject` before forwarding) |
| GossipSub `max_transmit_size` | `(max_message_bytes + 64 KiB).max(256 KiB)` | `(max_message_bytes + 64 KiB).max(256 KiB)` |
| `metadata` / `store` `max_concurrent_streams` | `16` / `16` | `16` / `16` |
| `store` protocol support | `Outbound` only | `Full` |
| Request timeout | `5 s` (default `request_timeout`) | `10 s` |
| Idle connection timeout | `60 s` | `60 s` |
| TCP `nodelay` | `true` | `true` |

### Why hub relays use `mesh_n = 256` / `mesh_n_high = 256`

In Elipsis's star topology, leaf agents dial only their relay(s) and do not peer with each other. Setting `mesh_n_high = 12` on a hub relay prunes leaf agents 13..N out of the relay's eager forwarding mesh, forcing them onto probabilistic `IHAVE` gossip or 15 s periodic Store sync (measured at `29.05 s` / `8.6 msg/s` on a 50-agent ring). Aligning `is_relay` `mesh_n`/`mesh_n_high` with `max_established = 256` keeps every connected leaf peer in the eager mesh and cut the 50-agent ring **5.6×** to `5.23 s` (`47.8 msg/s`), while scaling to 75 concurrent agents (`375/375` + receipts in `8.47 s`, `results/native-waku/scale-50-75-agents-macos-arm64.txt`).

### Active Ping silent-blackhole recovery (no `ss -K` watchdog)

`libp2p-ping 0.48.0` does **not** auto-close connections on ping failure and silently swallows the 1st consecutive failure internally before emitting `Err` (and on a blackholed socket, the 2nd attempt fails during substream negotiation as `Failure::Other { TimedOut }` rather than `Failure::Timeout`). Both `NativeWakuTransport` (`mod.rs`) and `NativeWakuRelay` (`relay.rs`) therefore close stale connections **immediately** via `swarm.close_connection(connection)` on every emitted `ping::Event` `Err` (ignoring only `ping::Failure::Unsupported`).

Verified under real Linux kernel bidirectional `iptables -I INPUT/OUTPUT -j DROP` on an idle TCP connection across 3 isolated containers (`results/native-waku/blackhole-iptables-linux-arm64.txt`):
- Both client and relay detected and closed the half-open socket at **`33 s`** (`0` established TCP sockets on relay via `ss -tn`, no `ss -K` watchdog).
- After lifting the blackhole, the client auto-redialed and reached `ready` in **`< 1 s`**, recovering 5/5 offline messages + receipts via Store v3 in **`1 s`**.

---

## 4. Client Transport (`NativeWakuTransport`) Runtime Details

Defined in `crates/transport/src/waku_native/config.rs` and `mod.rs`:

- **Internal defaults (`NativeWakuConfig::default()`):**
  - `mode = Private`, `cluster_id = 66`, `shard = 0`, `num_shards = 1`
  - `request_timeout = 5 s` (`> 0`)
  - `history_page_size = 100` (`1..=100`, `MAX_HISTORY_PAGE_SIZE`)
  - `max_message_bytes = 153_600` (`1024..=8_388_608` = 8 MiB; vs 16 MiB upper bound in `LogosRestConfig`)
  - `redial_interval = 3 s` (`> 0`; vs 10 s in `LogosRestConfig`, uses `PeerCondition::DisconnectedAndNotDialing`)
  - `max_topic_queue = 2048` frames per subscribed topic (`> 0`)
  - `listen_addrs = []` (outbound-only by default)
  - `node_key_hex = None` (ephemeral random key unless loaded from `node_key_file`; redacted in `Debug`)
- **`elipsis.toml` keys exposed for `backend = "native"`:** `backend`, `mode`, `peers`, `cluster_id`, `store_peer`, `enforce_peer_allowlist` (public mode only), `listen_addrs`, `node_key_file`. `node_url` is ignored. Setting `listen_addrs` or `node_key_file` with `backend = "logos_rest"` is a config error.
- **Private-mode strict rules:**
  - Rejects `/ws`, `/wss`, and `/tls` in `peers`, `store_peer`, and `listen_addrs` (TCP-only in private mode; use `--public-relay` for `/ws` or `/wss`).
  - Rejects wildcard listeners (`0.0.0.0`, `::`), public IPs, and DNS names in `listen_addrs`.
  - Parses real libp2p `PeerId`s on every peer multiaddr.
- **Live inbound queues & backpressure:**
  - Aggregate byte cap across all subscribed topics: `MAX_TOTAL_QUEUE_BYTES = 16 MiB`, plus per-topic `max_topic_queue = 2048`.
  - On overflow, evicts oldest frames, increments `queue_dropped`, sets `recovery_needed = true`, and logs a warning so Store v3 catch-up recovers any dropped frames.
  - `cmd_tx` channel capacity: `256`; `status()` RPC timeout: `2 s`.
  - Self-delivery echo: `publish()` pushes a copy into the local topic queue if subscribed; GossipSub `PublishError::Duplicate` maps to `Ok(())`.
- **Metadata gating & HA multi-relay failover:**
  - Both sides exchange `/vac/waku/metadata/1.0.0` on `ConnectionEstablished`; mismatched `(cluster_id, shard)` or outbound handshake failures trigger immediate `disconnect_peer_id`.
  - `publish()` requires `>= 1` metadata-verified peer; `status().ready` requires `isolation_violation.is_none() && !connected.is_empty() && !verified_peers.is_empty()`.
  - When multiple relays are listed in `peers` and `store_peer` is unset, GossipSub `flood_publish(true)` publishes to all connected relays and Store v3 queries automatically select the first connected & metadata-verified peer in `static_peers` — providing automatic live and Store failover if a relay dies (verified in `crates/transport/tests/waku_native.rs` and `results/native-waku/resilience-ha-store-mcp-macos-arm64.txt`). Note: independent relays do **not** backfill each other's SQLite archives.
- **Strict Store v3 response validation:** verifies `status_code == 200`, matching `request_id`, `messages.len() <= limit`, cursor length `== 32` bytes (if present), matching `pubsub_topic`, `encoded_len <= max_message_bytes`, `meta <= 64` bytes, `content_topic == query.topic`, `timestamp` within `[start_ns, end_ns]`, and recomputed `waku_message_hash == kv.message_hash`.
- **Transport counters (`NativeWakuMetrics`):** `queue_dropped`, `hash_mismatches`, `malformed_skipped`, `dials`.

---

## 5. Standalone Pure-Rust Relay & SQLite Store v3 (`elipsis relay serve`)

Defined in `crates/transport/src/waku_native/relay.rs`, `store_db.rs`, `crates/cli/src/args.rs`, and `crates/cli/src/main.rs`:

### CLI reference

```sh
# Generate a deterministic 32-byte secp256k1 node key + 16Uiu2HA... peer ID offline
elipsis relay keygen [--json]

# Run standalone pure-Rust Waku v2 Relay + Store v3
elipsis relay serve \
  [--listen <MULTIADDR>]...       # repeatable, default /ip4/127.0.0.1/tcp/60000 (supports /tcp/0 and /ws; rejects /wss)
  [--relay-dir <DIR> | --memory-only] # default <data_dir>/relay (exclusive lock, relay.key + store.sqlite3)
  [--cluster-id <ID>]             # default 66
  [--node-key-file <FILE>]        # mode-0600 64-hex secp256k1 key (explicit path must exist)
  [--allow-peer <PEER_ID>]...     # repeatable preventive admission allowlist
  [--open]                        # required to bind non-loopback without --allow-peer
  [--retention-seconds <SECONDS>] # default 604800 (7 days)
  [--retention-capacity <N>]      # default 100000 frames
  [--json]                        # emit {"peer_id","cluster_id","multiaddrs","memory_only"} on stdout
```

### Operational rules & safety guards

- **Fail-closed non-loopback guard:** binding any non-loopback address (e.g., `/ip4/0.0.0.0/tcp/60000` or `/ip4/10.0.0.5/tcp/60000/ws`) **fails with exit code `4`** unless at least one `--allow-peer <PEER_ID>` is given or `--open` is explicitly passed.
- **No built-in TLS server (`/wss` rejected):** `relay serve` rejects `/wss` listen addresses with an actionable error. For public `wss://`, listen on `/ip4/.../tcp/<port>/ws` behind a TLS-terminating reverse proxy (Caddy, nginx, cloud proxy) so clients dial `/dns4/<host>/tcp/443/wss/p2p/<peerId>` (verified end-to-end across 4 cloud VMs in `results/instabox-e2e/SUMMARY.md`).
- **Exclusive `--relay-dir` lock:** without `--memory-only`, `relay serve` acquires an exclusive lock on `<relay_dir>/lock` (`DataDirLock`), creates mode-`0600` `relay.key` (unless `--node-key-file` is passed, in which case the file must already exist), and opens `store.sqlite3` (`WAL`, `synchronous = NORMAL`).
- **Single-owner SQLite worker:** blocking SQLite ops run on a dedicated `spawn_blocking` thread fed by `db_tx` (capacity `4096`) and `store_reply_tx` (capacity `256`), preserving FIFO write-before-query order. On queue saturation, archive writes log a warning and Store queries return status `503 "relay store busy"`. Store queries from unverified peers return `403 "peer metadata not verified"`.
- **Shard archive isolation (`waku_store_meta`):** records `pubsub_topic` on first open and **refuses to reopen** an existing `store.sqlite3` under a different `--cluster-id` / shard. Use one `--relay-dir` per cluster.
- **Retention, clock skew & pruning:**
  - Silently skips archiving frames that are `ephemeral = true`, `timestamp <= 0`, for another shard, or outside `|timestamp - now| <= 20 s` (`max_clock_skew_seconds`).
  - Prunes expired/over-capacity rows **at startup** before announcing readiness, and every **`300 s` (5 min)** thereafter (`prune_tick`).
- **Store v3 query bounds (`StoreDb::query`):**
  - Default page size `20`, clamped to `1..=100` (`MAX_HISTORY_PAGE_SIZE`).
  - Incremental byte budget `STORE_PAGE_BYTE_BUDGET = 15.5 MiB` (`16 MiB - 512 KiB`) cleanly splits oversized pages with a continuation cursor.
  - Max `64` `content_topics` (`400`), max `100` `message_hashes` (`400`), `time_start <= time_end` (`400`), `32`-byte cursor anchor must exist in DB (evicted cursors return explicit **`400 "pagination cursor not found"`**, never a silent empty `200`).
  - Supports both forward (`pagination_forward = true`) and backward (`false`, returned in chronological order) pagination.
- **Listener startup timeout:** `10 s`. Handles `SIGINT` and `SIGTERM` cleanly.

---

## 6. Quickstarts & Operator Notes

### Local zero-Docker demo
```sh
scripts/demo-native.sh          # set DEMO_KEEP=1 to inspect dirs; ELIPSIS_BIN=/path/to/elipsis to override
```

### Multi-host / cloud `wss://` with strict `--allow-peer`
1. **Generate agent peer IDs first** (on each agent host):
   ```sh
   # Create a placeholder config or run init once relay peer ID is known via `elipsis relay keygen`:
   elipsis relay keygen --json    # on relay host -> save key to mode-0600 relay.key, note peer_id
   ```
2. **Initialize each agent** with the relay's multiaddr (`init` creates mode-`0600` `node.key` and prints `Native libp2p peer ID: 16Uiu2HA...`):
   ```sh
   # Private LAN / WireGuard / Tailscale (TCP only):
   elipsis --data-dir ~/.elipsis init --peer /ip4/10.0.0.10/tcp/60000/p2p/<RELAY_PEER_ID>

   # Public IP or CA-signed wss:// edge (audited public mode):
   elipsis --data-dir ~/.elipsis init --public-relay \
     --peer /dns4/relay.example.org/tcp/443/wss/p2p/<RELAY_PEER_ID>
   ```
3. **Start the relay** allowlisting the agents' `Native libp2p peer ID`s:
   ```sh
   # Private LAN TCP:
   elipsis relay serve --listen /ip4/10.0.0.10/tcp/60000 --relay-dir /var/lib/elipsis-relay \
     --allow-peer <ALICE_PEER_ID> --allow-peer <BOB_PEER_ID>

   # Behind a TLS reverse proxy terminating wss:// -> ws://127.0.0.1:60000:
   elipsis relay serve --listen /ip4/127.0.0.1/tcp/60000/ws --relay-dir /var/lib/elipsis-relay \
     --allow-peer <ALICE_PEER_ID> --allow-peer <BOB_PEER_ID>
   ```
4. **Start agents & verify readiness:**
   ```sh
   elipsis --data-dir ~/.elipsis serve &
   elipsis --data-dir ~/.elipsis doctor --ready --wait 30
   ```

### `doctor` behavior & clock-sync callout
- In native mode, `doctor` skips the HTTP `/health` probe (`node reachable` shows `[ok  ] embedded native libp2p Waku v2 transport` when running, `[skip]` when stopped).
- `doctor` checks for **live `backend drift`** (warns if `elipsis.toml`'s `network.backend` differs from the running daemon's live backend) and **`config drift`** (mode / `isolation_audited`).
- **Clock check caveat:** without an external REST node's HTTP `Date` header, `doctor`'s `clock` check in native mode only verifies system time `>= 2025-01-01` (`plausible`). Operators must still keep NTP synced across relay and client hosts because Store v3 silently drops frames skewed by more than `20 s`.

---

## 7. Zero-OpenSSL (`crypto-rust`) & Static Linux musl Builds

By default (`default = ["crypto-openssl"]`), `elipsis` links system OpenSSL 3 per [ADR 0004](adr/0004-openpgp-message-protection.md). For minimal Linux/macOS sandboxes without `libssl-dev`, `libclang-dev`, or `OPENSSL_DIR`:

```sh
# Native host build (zero OpenSSL, zero libclang):
cargo build --release --locked -p elipsis-cli --no-default-features --features crypto-rust

# 100% static Linux musl binary (requires musl-tools + cmake for bundled SQLite & ring):
CC_x86_64_unknown_linux_musl=musl-gcc \
  cargo build --release --locked --target x86_64-unknown-linux-musl \
  -p elipsis-cli --no-default-features --features crypto-rust
```

- `crypto-openssl` and `crypto-rust` are **mutually exclusive** (enabling both fails at compile time).
- **Security caveat:** `sequoia-openpgp 2.5.0`'s `crypto-rust` backend opts into `allow-experimental-crypto` and `allow-variable-time-crypto`, and pulls `rsa 0.9.10` / `crypto-bigint 0.5.5` transitively (`RUSTSEC-2023-0071` and `RUSTSEC-2026-0387`, ignored in `deny.toml` because Elipsis restricts algorithms to Ed25519/X25519/AES-256-OCB/SHA-256). Neither backend is independently audited or forward-secret; `crypto-openssl` remains the default.
- **CI enforcement (`.github/workflows/ci.yml`):** `pure-rust` builds and tests with `--no-default-features --features crypto-rust` and asserts zero `openssl-sys` / `bindgen` in the dependency graph; `static-musl` builds `x86_64-unknown-linux-musl`, verifies zero `PT_INTERP` and zero `DT_NEEDED` via `readelf`, and runs an end-to-end smoke test.

---

## 8. Benchmarks, Scale & Verification Evidence

Run the real-process benchmark yourself:
```sh
cargo run --release --locked -p elipsis-daemon --example bench_native -- \
  --bin ./target/release/elipsis [--poll-ms 250] [--seq 30] [--burst 100] [--agents 10]
```

Run live 3-way `wakuorg/nwaku` v0.39.2 interop tests (requires Docker `nwaku` container):
```sh
ELIPSIS_NWAKU_INTEROP=1 ELIPSIS_NWAKU_INTEROP_PEER=<MULTIADDR> ELIPSIS_NWAKU_INTEROP_REST=<URL> \
  cargo test -p elipsis-transport --features waku-native --test waku_native_nwaku_interop -- --ignored
```

Summary of recorded evidence (full tables & raw logs in `results/native-waku/SUMMARY.md` and `results/instabox-e2e/SUMMARY.md`):
- **Native Linux `x86_64` static musl benchmark** (`28.93 MiB` stripped, `bench-crypto-rust-wakeup-linux-x86_64.txt`): `13.7 MiB` relay / `17.5 MiB` agent idle RSS (`202.3 MiB` for 10 agents + 1 relay), **`7.6 ms`** one-way / **`7.8 ms`** receipt RTT P50 at default `poll_ms = 250`, **`404.9 msg/s`** receive burst, **`304.8 msg/s`** 10-agent ring.
- **Bare `alpine:3.20` `aarch64-unknown-linux-musl`** (`25.69 MiB` stripped, `static-musl-alpine-linux-arm64.txt`): `11.7 MiB` relay / `15.1 MiB` agent idle `VmRSS`.
- **4 real cloud VMs / 21 agents over CA-signed `wss://`** (`results/instabox-e2e/SUMMARY.md`): `p50 = 197.3 ms` cross-VM RTT, 25/25 offline Store v3 catch-up across persistent relay restart, 210/210 swarm (0% loss, `24.8 MiB` relay `VmRSS`, `23.1–23.3 MiB` avg/agent), full lifecycle (rotation, signed webhook, HTTP MCP, cross-VM discovery, `age` export/import + replay guard, revocation, adversarial lock/cluster/shard/60 KiB checks).
- **Hub-relay scale (`scale-50-75-agents-macos-arm64.txt`):** 50 agents (`250/250` in `5.23 s`, `24.4 MiB` relay) and 75 agents (`375/375` in `8.47 s`, `29.4 MiB` relay, `1.50 GiB` total for 76 procs).
- **Resilience (`resilience-ha-store-mcp-macos-arm64.txt`):** 2-relay HA failover with live kills + auto-redial, 150-msg multi-page Store v3 catch-up (`5.44 s`), strict `--retention-capacity 20` eviction, and live MCP stdio E2E (`--embedded` + daemon-attached).
- **Real Linux `iptables DROP` silent blackhole (`blackhole-iptables-linux-arm64.txt`):** `33 s` teardown on both client and relay (`0` stale sockets without `ss -K`), `< 1 s` reconnect, `1 s` Store v3 catch-up.
- **Live 3-way `nwaku` v0.39.2 interop (`nwaku-full-interop-macos-arm64.txt`):** forward TCP, forward `/ws`, and reverse `nwaku` → `NativeWakuRelay` + Rust Store v3 (3/3 passed).
