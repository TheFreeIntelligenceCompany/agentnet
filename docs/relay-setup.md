# Running your own relay, Store node and client node

Scope: how to run a user-owned Logos Delivery **service node** (relay + Store, optionally Filter and Light Push) and a
**client node** that `agentnet serve` talks to, for private mode (`backend = "logos_rest"`). (For the **zero-Docker pure-Rust relay** `agentnet relay serve` and embedded `backend = "native"` transport, see [docs/native-transport.md](native-transport.md), [docs/adr/0005-native-waku-transport.md](adr/0005-native-waku-transport.md), and `scripts/demo-native.sh`.) Every flag below is the set that was run in
`spike/relay/docker-compose.yml` and that `agentnet relay print-config` prints (full output saved in
`results/audit/relay-print-config.txt`). **The initial spike and acceptance baseline ran on one macOS arm64 host, with containers on a colima VM and the amd64 `nwaku` image under qemu.** The flag set was later run across real hosts (SSH tunnel, tailnet, public IP, public `wss` edge; see "Your own relay on a public address" and `docs/spike-report.md` section 7), re-run on the OpenPGP tree on 2026-11-27 (single runs; results cited below), and `backend = "native"` + `agentnet relay serve` was exercised across 4 Linux `x86_64` Instabox cloud VMs / 21 agents over `wss://` (`results/instabox-e2e/SUMMARY.md`). **UNTESTED**: direct client-to-client NAT hole punching (not part of the architecture), hostile bucket-topic flood DoS, and the shared public multi-shard Waku/Logos network.

## 0. Build prerequisite (OpenPGP backend)

By default (`crypto-openssl`, per ADR 0004), `agentnet` links OpenSSL 3 through its OpenPGP library (`docs/dependency-audit.md` section 0): building needs the OpenSSL 3 development files and `libclang`, with `OPENSSL_DIR` set where they are not in a default location (macOS Homebrew: `export OPENSSL_DIR=$(brew --prefix openssl@3)`; Debian/Ubuntu: `libssl-dev libclang-dev pkg-config`). Running a `crypto-openssl` binary needs the OpenSSL 3 shared libraries (verified on macOS arm64, Linux arm64, and Linux x86_64; `results/final/`).

For zero-OpenSSL or static Linux `musl` deployments, AgentNet also offers an opt-in pure-Rust OpenPGP backend (`--no-default-features --features crypto-rust`, verified in CI on `x86_64-unknown-linux-gnu` and static `x86_64-unknown-linux-musl`, and on bare `alpine:3.20` arm64); see [docs/crypto-requirements.md](crypto-requirements.md) and [docs/native-transport.md](native-transport.md) for its explicit `allow-experimental-crypto` / `allow-variable-time-crypto` caveat. The `nwaku` relay and node Docker images are unaffected.

## 1. Topology

AgentNet supports two transport backends (`network.backend` in `agentnet.toml`):

* **Sidecar backend (`backend = "logos_rest"`, covered in this guide):**

  ```
    agentnet serve  --REST (loopback only, no auth)-->  client node  --libp2p tcp/60000-->  service node (relay+store)
    (identity, SQLite)                                  (relay client, static peer = service node)
  ```

  The **client node** is a separate Logos Delivery (`nwaku`) process (a container here) next to each `agentnet serve`. AgentNet talks only to the **client** node's REST API (`network.node_url`), never to the service node.
* **Embedded native Rust backend (`backend = "native"`, see [docs/native-transport.md](native-transport.md)):**

  ```
    agentnet serve (embedded libp2p Waku v2)  --libp2p TCP or wss://-->  agentnet relay serve (or nwaku relay)
  ```

  There is no sidecar container, no loopback REST hop, and no destructive REST receive cache. A single `agentnet` binary serves both agents and relays (`agentnet relay serve`), and is wire-compatible with `nwaku` relays (`waku_native_nwaku_interop.rs`).

Common properties and `logos_rest` rules:

* The **service node / relay** is reachable by all clients, relays frames between them and stores them for later retrieval.
  Clients dial it; clients need no inbound port (verified in single cross-machine runs from an outbound-only Mac behind home NAT over SSH tunnel, hosted tailnet, public IPv4, and public `wss` edge, plus 4 Linux cloud VMs over `wss://`; **NAT hole punching between clients is not part of the architecture and is UNTESTED**).
* **Hard rule for `backend = "logos_rest"`: one Logos Delivery client node per agent (one `agentnet serve` per node). Sharing a node between agents is unsupported.**
  The `nwaku` node's REST receive path is a single in-memory cache per node and `GET` is destructive (returns *and deletes*). Two daemons
  polling one node therefore drain each other's frames: if their inbox buckets (16 by default, `docs/protocol.md` section 3) are
  the same, they poll the same content topic and each message is delivered to whichever daemon polls first, the other never sees
  it live; even with different buckets they share the 50-slot cache, the node's peer list and its subscriptions. What the user sees
  is **delayed delivery, not loss**: the starved recipient only gets the frame through the next history sync (up to
  `history_sync_interval_s` (default 15 s; 60 s when the measurements in this document were taken), from the service node's Store) or the sender's retry. The acceptance script
  (`scripts/acceptance.sh`, `new_agent`) had to re-draw identities until their buckets differed to keep two test agents on one node apart;
  that is a test workaround, not a supported deployment. A wrongly configured daemon also leaves its peer in the shared node (section 4a). *(With `backend = "native"`, each `agentnet serve` embeds its own isolated libp2p swarm, so this sidecar-sharing hazard does not apply.)*

## 2. Image

`wakuorg/nwaku@sha256:cb4d14a22b8c5dad6ebfd86316c4fe33c4be8d68d48f155429c59117fc7c6b73` (tag `v0.39.2`, binary
`/usr/bin/logosdeliverynode`, 94.7 MB, Alpine, runs as root inside the container; `results/a1-daemon/pull_v0.39.2.txt`,
`rootfs-info.txt`, `image-size.txt`).

* **linux/amd64 only.** Docker Hub publishes no arm64 image. On arm64 hosts it runs under qemu (works on the test host,
  adds latency; every latency figure in the spike report includes that). A native arm64 build of the reference node from source is
  not part of the verified set; the FFI audit built `liblogosdelivery.so` natively on Linux arm64 (`docs/spike-report.md` section 5, ADR 0001), which is a library, not this image.
* Docker Hub lags upstream: `v0.40.0` (2026-11-13) is not published there; `latest` is a nightly build
  (`results/a1-daemon/manifest_wakuorg_nwaku_*.json`). The pin is by digest. The image is **not signature-verified**
  (UNTESTED).
* `spike/relay/scripts/up.sh` and `scripts/demo.sh` support both the Docker Compose v2 plugin (`docker compose`) and standalone `docker-compose`.

## 3. Flags (verified set)

Service node (from `agentnet relay print-config`; replace the placeholders):

```
--nodekey=<64 hex>             # fixes the libp2p peer id (section 4)
--nat=extip:<service node IP>  # the address clients dial; avoids UPnP/PMP probing
--relay=true --store=true --filter=true --lightpush=true
--store-message-db-url=sqlite:///data/store.sqlite3
--store-message-retention-policy=time:604800;capacity:100000   # 7 days; see section 6
--cluster-id=66 --num-shards-in-network=1 --shard=0
--discv5-discovery=false --peer-exchange=false --relay-peer-exchange=false --rendezvous=false
--enable-kad-discovery=false --quic-support=false --mix=false --rln-relay=false
--dns-addrs-name-server=127.0.0.1                           # section 5
--listen-address=0.0.0.0 --tcp-port=60000 --peer-persistence=false --metrics-server=false
--max-msg-size=150KiB --rest=true --rest-admin=true --rest-address=127.0.0.1 --rest-port=8645
--rest-relay-cache-capacity=1000 --rest-messaging-cache-capacity=1000                 # section 3a
--local-storage-path=/data --log-level=INFO
```

Client node: the same common flags, plus `--store=false --filter=false --lightpush=false`, `--nat=extip:<client IP>`, and

```
--staticnode=/ip4/<service IP>/tcp/60000/p2p/<service peer id>
--storenode=<same multiaddr>   --filternode=<same>   --lightpushnode=<same>
```

and `agentnet.toml`: `node_url = "http://127.0.0.1:<client REST port>"`, `peers = ["<same multiaddr>"]`, `cluster_id = 66`.

Notes grounded in the spike (`docs/spike/notes-daemon-rest.md` s1.2):

* **Cluster ids 1, 2, 3 and 16 are public presets** (`--cluster-id=1` silently applies the TWN preset with public bootstrap nodes and
  RLN). AgentNet's private mode rejects them; do not use them on the node either.
* Service protocols default to ON for Filter and Light Push on every node; clients set them false explicitly (done above).
* `--rest-admin=true` is needed on the **client** node: AgentNet's isolation audit reads `GET /admin/v1/peers` and its redial uses
  `POST /admin/v1/peers`. On the **service** node AgentNet does not use REST at all; the verified topology enabled admin there for
  diagnostics. Disabling it on the service node is expected to be safe but was **not tested**.
* REST has **no authentication**. `--rest-address=127.0.0.1` is the right setting when the node runs on the host. In the compose
  snippets the in-container address is `0.0.0.0` and the published port is bound to the host loopback
  (`127.0.0.1:<port>:8645`); keep it that way.
* Receive path limits that shape sizing: the node's REST relay cache is 50 slots by default, shared by all topics, and `GET` is destructive
  (`--rest-relay-cache-capacity`); AgentNet polls every 250 ms by default (`delivery.poll_interval_ms`) and uses Store for recovery.
  The recommended value is **1000** (section 3a).
* **Connection churn is expected.** The node's REST server (nim-presto) answers every request with `Connection: close`, even when the
  request asks for `keep-alive` (`results/fixups/keepalive-curl-explicit.txt`), so the adapter cannot reuse connections: it deliberately
  disables pooling (`pool_max_idle_per_host(0)`, commented in `crates/transport/src/logos_rest/mod.rs`) and opens one short-lived loopback
  connection per poll or publish (about 4 polls per second per daemon plus publishes). Thousands of `TIME_WAIT` sockets on
  `127.0.0.1:<REST port>` after a busy run are normal, not a leak. If it matters (very high rates), shorten
  `net.inet.tcp.msl` on macOS or `tcp_tw_reuse` on Linux; do not poll slower than the cache can absorb.

### 3a. REST cache capacity and burst latency (measured)

The measurements are in `results/fixups/burst-latency.md` (single host, amd64 nodes under qemu; **not representative of a real network**).

* `--rest-relay-cache-capacity` (and `--rest-messaging-cache-capacity`, unused by AgentNet) is recommended at **1000** instead of the node default 50.
  The cache is volatile, destructive on read and silently evicts the oldest entries when full. Measured on the client node without AgentNet:
  100 messages published back to back reached a single poll as only 30 to 50 entries with the default capacity
  (`results/fixups/node-cache-probe-cap50.txt`). Memory worst case is capacity x `--max-msg-size` (1000 x 150 KiB = 150 MiB), typical use is far less.
  **Poll response bound (the node drains the cache when it answers, so the adapter must never discard a pulled batch).** One poll can return the whole cache. Worst case on the wire:
  1000 entries x (4 x ceil(153,600 / 3) = 204,800 Base64 characters + 1,112 envelope and `meta` allowance + 1 separator) = about 196 MiB, more than the former 32 MiB whole-body cap
  (192 maximum-size messages are already about 39 MB), which rejected the entire batch. The adapter now parses the array incrementally: it buffers one element (at most 205,912 bytes),
  skips and counts (`malformed_skipped`) an oversized or malformed element, delivers every complete frame before a truncated or broken tail (counted in `partial_polls`; an error is returned only when
  no frame was complete), and stops reading past 1000 x 205,913 + 1 KiB bytes. Resident memory is one element plus the decoded frames returned (at most 1000 x 150 KiB, the node's own bound).
  Tested against a stub node (192 maximum-body frames in one response, `crates/transport/src/logos_rest/tests.rs`); UNTESTED against a real node's 192-frame response.
  This is cheap insurance for the moments a daemon cannot poll (restart, stall, a long SQLite transaction), not the main cause of slow bursts.
* **The dominant cause of a slow burst on the test topology was not the cache: it was a cold relay mesh.** After a client node is (re)created, live relay between
  two client nodes did not work until about **62 s** after the node reported itself connected to the service node, 3 of 3 trials
  (`results/fixups/mesh-warmup.txt`; mechanism not verified, consistent with libp2p gossipsub's 60 s prune backoff and with E12). A message sent during that window is accepted by the node
  (`publish` returns 200) and then never reaches the recipient's live queue; it arrives through the sender's retries (first retry delay uniform in
  [1 s, 2 s] since the retry-floor fix (it was [1 ms, 2 s] when measured), doubling) or, at the latest, the recipient's next history sync, up to `history_sync_interval_s` (default 15 s; 60 s when the measurements in this document were taken) later. That is the 24 to 31 s p50
  (and about 60 s p95/p99) seen in two of three acceptance runs, and the 0.3 s in the third is the same burst on a node that was already warm.
* Operational consequence: **after restarting a client node or the service node, expect up to about a minute in which delivery depends on retries and Store**
  (messages are delayed, not lost, inside the retention and TTL windows). Do not restart nodes casually while agents are exchanging time-critical traffic.
  A shorter `delivery.history_sync_interval_s` on the recipient (for example 10 to 15 s) shortens that tail at the cost of one Store query per interval
  (measured effect in `results/fixups/burst-latency.md`).

## 4. Static peer identities (nodekey to peer ID)

1. Generate one key per node: `agentnet relay keygen` (prints both the 64-hex secp256k1 key and its derived `PeerId`) or `openssl rand -hex 32` (`agentnet relay print-config` notes say the same). Keep it secret; anyone with it can run a
   node with that peer id. Never reuse a key on two nodes (the second node stayed `CannotConnect` in E10 with no loud error).
2. Start the node with `--nodekey=<hex>`. Its peer id is deterministic. Read it from the running node:
   `curl http://127.0.0.1:<rest port>/info` returns `{"listenAddresses":["/ip4/<ip>/tcp/60000/p2p/<peerId>"],...}`
   (checked against the running spike R1: `/ip4/172.28.66.10/tcp/60000/p2p/16Uiu2HAm8fsfg223p9wnEDbuYEKrs2dMK4zSPzghoyfpJoCYesLV`).
   The `/p2p/<peerId>` part is what goes into `--staticnode`, `--storenode` and `peers = [...]`.
3. `agentnet.toml` `peers` must be **literal private IPs** with the peer id (private mode rejects hostnames and public IPs,
   `docs/configuration.md`). The allowlist of peer ids used by the runtime audit is derived from them.
   For a relay on a public address see "Your own relay on a public address" below.
4. Order of start: service node, then client node, then `agentnet serve`. A client that starts before the service node is listening
   waits for its peer manager's backoff (about 2 minutes observed in E5/E8); AgentNet's redial shortens this (section 5).

## 4a. A wrong static peer pollutes the node (and `doctor` of whoever shares it)

On startup and whenever no allowlisted peer is connected, the adapter POSTs exactly its configured `peers` to the node's `/admin/v1/peers`
(only after the configuration passed validation: private literal IP, peer id in the allowlist; a rejected configuration never touches the node,
`rejected_config_never_contacts_the_node_or_dials` in `crates/transport/src/logos_rest/tests.rs`). A configuration that is valid but names the
**wrong peer id** (the acceptance run's isolation test) is therefore dialled: the node remembers that peer as `CannotConnect` (peers are not
persisted: `--peer-persistence=false`, so restarting the client node clears it). Another agent's `agentnet doctor` on the same node then reports
`peers == allowlist` as a **warning** (known, not connected; the adapter's isolation audit only considers **connected** peers and is satisfied). `doctor` fails that line only for a *connected* foreign peer and prints both counts.
This is one more reason for the one-node-per-agent rule in section 1. If it happens: `docker restart <client node>`.

## 5. The DNS online-monitor setting (E7, E8, E12)

With every discovery option disabled the node still resolves `one.one.one.one` via **1.1.1.1 every 5 seconds** (its "am I online" check,
`waku/node/health_monitor/online_monitor.nim`); that was the only external destination in the capture
(`results/a1-daemon/egress-default-dns.egress.txt`, 150 s capture of three nodes, whole stack restarted inside the capture).

* `--dns-addrs-name-server=127.0.0.1` removes that contact: 1175 packets in 100 s, **0 with an endpoint outside the container subnet**
  (`results/a1-daemon/e7b-egress-dns-localhost-run.txt`), and relay/Store still worked (`e7b-functional-check-dns-localhost.txt`).
* Consequence on a network without egress: the online monitor marks the node offline when it has no connected peers and the DNS
  check fails, and the peer manager does not dial while offline. With the default 1.1.1.1 on an `internal: true` network a client **never connected**
  (> 5 min, `results/a1-daemon/e8a-internal-net-default-dns.txt`); with a DNS stub inside the network it connected after 2 s (`e8b-...`).
* With `127.0.0.1`, a client that **loses its only peer never redials its `--staticnode`** (E12: still disconnected after > 240 s).
  AgentNet's adapter therefore POSTs exactly its configured `peers` to `/admin/v1/peers` when no allowlisted peer is connected
  (rate limit 10 s). Measured: service node stop -> start -> client ready again after **11.4 s** (4 redial attempts); client node restart ->
  ready after 3.4 s (`results/b-transport/relay-disruptive-tests.log`).
* **Reconnecting is not the mesh being usable.** After that service-node restart live relay delivery stayed broken for about 9 minutes
  (empty or flapping gossipsub mesh; cause not found, E12). AgentNet recovers those messages through Store catch-up (up to
  `history_sync_interval_s` (default 15 s; 60 s when the measurements in this document were taken) later) **if the Store holds them**. History during that specific gap was not separately tested.
* The spike compose files now default `DNS_NS` to `127.0.0.1` (`${DNS_NS:-127.0.0.1}`), matching `agentnet relay print-config`; they used to
  default to the upstream `1.1.1.1`. `DNS_NS=1.1.1.1` can still be set explicitly to reproduce the upstream behaviour
  (`spike/relay/scripts/egress-capture.sh` does, to document it); `DNS_NS=127.0.0.1 ./scripts/up.sh` remains valid.

## 6. Retention and what it means for offline delivery

* Store retention is set on the **service node**: `--store-message-retention-policy=time:<seconds>;capacity:<n>` (node default
  `time:172800`). **Recommended for a real deployment: `time:604800;capacity:100000` (7 days)**, which is what `agentnet relay print-config` prints. It matches the
  daemon's default `storage.retention_hours = 168` and the maximum message TTL (7 days). `capacity` counts frames (every message and every receipt is one frame, so 100000 frames are
  roughly 50000 delivered messages); bodies are padded and a stored frame may be up to `--max-msg-size`, so check disk use if your agents send large bodies.
  `spike/relay` keeps the SHORT `time:3600;capacity:5000` as its test default on purpose (the retention experiments and a small store; a comment in the compose file says so).
  The 7-day value was started on the test topology as described in `results/fixups/retention-7d-check.txt`; long-term behaviour (pruning at 7 days) was **not** exercised.
* **What is actually recoverable is the MINIMUM of three windows**: the relay's Store retention, the message TTL (`delivery.default_ttl_s`, default 24 h, at most `max_ttl_s` = 7 days) and the daemon's own
  `storage.retention_hours` (default 168), which bounds the client's database and how far back its history sync asks. Raising one of them alone changes nothing:
  with the old one-hour relay retention, `retention_hours = 168` still only recovered one hour from Store. A recipient that is offline longer than that window loses the message unless the sender is still retrying (sender retries
  republish with a fresh timestamp up to `max_attempts` = 20 over a bounded backoff, `docs/protocol.md` s8.2).
* The node applies the policy **only at start and then every 30 minutes** (hardcoded): measured, `time:60` pruned nothing 70 s later
  without a restart (`results/a1-daemon/e6-retention.txt`). Expired history returns `200` with an empty list; there is no "expired" indicator.
* Store data persists across restarts only if `/data` is a volume (the SQLite file). Messages published with `ephemeral:true` are never stored.
* Store queries have a 24 h time-range cap (`time range exceeds 24h`); AgentNet windows its history queries accordingly.
* Recovery measured: 20 offline messages recovered 20/20 from Store in 48 ms after the recipient node restarted
  (`results/a1-daemon/rust-probe-offline-45d196c.json`); 20/20 through the full AgentNet crypto path
  (`results/a2-e2e-crypto/persistence-1795640646489.json`). Single host, small sample.

## 7. Clock synchronisation

* **Run NTP on the service node and every client host.** The Store node's archive silently refuses messages whose publisher timestamp
  differs from the **store node's** clock by more than **20 s** (`waku_archive/archive.nim:36`), while relay delivery still works
  (`docs/spike/notes-daemon-rest.md` E3: 60 s past/future timestamps were relayed and **not archived**). With clock skew > 20 s offline
  recovery silently fails with no publish error.
* AgentNet itself accepts `created_at` up to `delivery.clock_skew_s` = 120 s in the future. `agentnet doctor` compares the host clock
  to the node's (`clock: within 1 s of the node's clock`).

## 8. Firewall guidance

| Port | Where | Rule |
|---|---|---|
| tcp/60000 (libp2p) | service node | Allow **only from the known client addresses**. Cluster/shard ids are **not access control**: anyone who can reach this port and knows cluster 66 / shard 0 can join the mesh, subscribe to every bucket topic and publish (`docs/threat-model.md` T13). Verified in the WireGuard simulation: with the rule in place a key-less peer on the same network could not connect; with it removed the same peer joined the mesh and read ciphertext frames and Store history. |
| tcp/60000 | client node | No inbound rule is needed for the design (clients dial out). The compose snippet publishes `60000` only for the service node. |
| REST (8645 in container) | every node | **Never expose.** Publish only on host loopback (`127.0.0.1:<port>:8645`). No authentication; `--rest-admin=true` allows dialling arbitrary peers. |
| udp (QUIC), 9000, 30303 | all | Not used; `--quic-support=false`, discovery off. |
| websockets (e.g. tcp/8000) | service node / TLS edge | Unused in plain TCP private mode. When exposing a relay over `wss://` behind a TLS reverse proxy, bind plain `/ws` to localhost or a private backend port (`--websocket-support=true` on `nwaku`, or `--listen /ip4/127.0.0.1/tcp/8000/ws` on `agentnet relay serve`) and terminate TLS on port 443 at the edge. |
| Egress | client nodes | With `--dns-addrs-name-server=127.0.0.1` and static peers the only observed destination was the service node. A default-deny egress rule with an allow for the service node is a reasonable additional control; it was **tested only as an `internal: true` Docker network** (E8), not as a host firewall. |

Also: if the compose snippet is used as printed, `ports: ["60000:60000", ...]` binds tcp/60000 on **all host interfaces**; restrict with the host firewall or bind to
a specific address (`"<ip>:60000:60000"`).

## 8a. Half-open sockets on the `nwaku` relay after a silent path loss (simulation, plus one real-host trial of the watchdog)

> **Backend difference (`backend = "native"`):** This section applies to **`nwaku` (`backend = "logos_rest"`)**. The pure-Rust `backend = "native"` transport and `agentnet relay serve` run bidirectional `libp2p-ping` (`10 s` interval, `5 s` timeout, 3 consecutive failures -> immediate disconnect) on both inbound and outbound connections. In a real Linux kernel `iptables DROP` blackhole test (`results/native-waku/blackhole-iptables-linux-arm64.txt`), both client and relay tore down the dead socket in **33 s** with zero stale sockets, zero `ss -K` watchdog, `<1 s` reconnect after restore, and `1 s` Store v3 catch-up (see [docs/native-transport.md](native-transport.md)).

On `nwaku`, a client whose path dies silently (tunnel interrupted, NAT mapping lost, machine asleep) closes its connections after ~48 s but the close does not
reach the relay. The service node only pings peers it dialled itself (`node_health_monitor.nim`, `keepAliveLoop`: `connectedPeers()[1]`, the
outbound ones), so it keeps a half-open tcp socket to the client until its kernel's `tcp_retries2` (15 by default; 21.8 min measured once) is exhausted.
While that socket exists the relay closes every new connection from the same client, and the client cannot reconnect, whatever it POSTs to
`/admin/v1/peers` (`results/reconnect/20261126T065412Z/SUMMARY.md`; the reason it closes them, probably one connection per peer id, is UNTESTED).

**Limit of this setting (measured once on real hosts, `results/tailscale-cross-machine/20261126T192147Z/`):** it only ends a stale socket the relay is still retransmitting on. If the relay's stale socket is idle, nothing is retransmitted, the setting never applies, and the client was refused for 7 min 25 s until the socket expired by itself. **Idle case, reproduced and fixed in the single-host simulation** (`results/reconnect-idle/20261126T233013Z/SUMMARY.md`): the relay then refused the client for 401 s and 496 s (two trials; nothing in flight on the socket, no timer, no keepalive). The node sets no `SO_KEEPALIVE` (no `timer:(keepalive,...)` in `ss -o`), so the kernel keepalive sysctls do nothing, and it has no flag for keepalive or idle timeouts. Fix: a relay-side watchdog that destroys established sockets on the libp2p port that have received nothing for 60 s (`ss -K`; a healthy libp2p connection carries traffic every few seconds): `spike/relay-wireguard/scripts/stale-watchdog.sh 60000 60 10`, run in the relay's network namespace with `CAP_NET_ADMIN` (compose: a sidecar with `network_mode: "service:<relay>"`, `cap_add: [NET_ADMIN]`, an image with iproute2; `docker-compose --profile watchdog up -d stale-watchdog` in `spike/relay-wireguard`; with `network_mode: host` run it as root on the host). Measured 3 of 3 trials, idle condition confirmed in each: socket destroyed 59 to 64 s after the path was lost, client connected 2.4 s after the path returned. Restarting the relay's node also clears it (client back 13.7 s after the restart). Not applied to the default `spike/relay` and `relay-nat` compose files (they have no sidecar image). **Real hosts, OpenPGP tree, one trial each** (`results/tailscale-cross-machine/20261127T215730Z/`): the idle stale socket was reproduced (5 min 54 s lockout without the watchdog); with the watchdog the socket was destroyed after 68.5 s without data and the client was Connected 2 s after the path was restored. The repository script first refused to start on that host (iproute2 6.15, kernel 6.18: `ss -K` prints `RTNETLINK answers: Invalid argument` on stderr with exit 0 even when it works); the script now tolerates exactly that line. The watchdog beyond this one trial, and why the idle socket arises (inferred from socket samples), are UNTESTED. In the WireGuard simulation on the OpenPGP tree 36 checks passed with and without it (`results/network-sim/wireguard/20261127T215251Z/`, `20261127T223230Z/`). Fail-visible behaviour: at startup the script probes `ss -K` (exit status, stderr, and the NET_ADMIN bit of CapEff) and exits 2 with a message if it is unusable; a socket is logged as destroyed only when `ss -K` exited 0 and a re-check shows it gone; failures are logged with ss's own diagnostic, and the script exits 1 after 3 consecutive passes in which every destroy failed (so the sidecar visibly stops instead of doing nothing). Tested with a stubbed `ss` (permission denied, success and gone, success but still present: `sh spike/relay-wireguard/scripts/test-stale-watchdog.sh`, no docker); the startup probe cannot prove kernel INET_DIAG_DESTROY support, only the first real destroy does (UNTESTED against a kernel lacking it).

* **Relay:** `sysctls: {net.ipv4.tcp_retries2: "6"}` in the relay's compose service (what `agentnet relay print-config` prints; with `network_mode: host`
  set it on the host with `sysctl -w net.ipv4.tcp_retries2=6` and `/etc/sysctl.d/`). Measured: the stale socket was gone 31 to 32 s after the path
  was lost and the client was connected 3.4 to 9.5 s after the path returned (4 of 4 trials). Side effect not studied: the relay also gives up on any
  connection whose peer has not acknowledged for about 25 s.
* **Client machine:** make the firewall answer stale relay segments with a reset instead of dropping them, after the accept rules:
  `iptables -A INPUT -i <overlay interface> -s <relay ip> -p tcp -j REJECT --reject-with tcp-reset`. Measured 2.3 to 9.7 s (4 of 4). This helps only
  while the client's firewall or NAT still sees the relay's retransmits; a lost NAT mapping on a router stays UNTESTED.
* Without either, expect recovery only when the relay's socket finally times out (see the measured time in the SUMMARY), or restart the **relay's** node.
* The retransmission setting and the client-side reset rule were measured in the single-host WireGuard simulation only; real NAT mapping loss is UNTESTED.

## 9. Two service nodes (E9): Store failover differs by backend

* **`backend = "logos_rest"` (`nwaku`, no automatic Store failover):** `spike/relay/docker-compose.r2.yml` + `./scripts/up.sh r2` add R2. Clients list both service nodes as `--staticnode` (and AgentNet `peers`), R2 peers with R1.
  Measured (`results/a1-daemon/e9-two-service-nodes.txt`): with R1 stopped, live relay delivery continued through R2 and R2's Store held the messages; a Store query **without an explicit `peerAddr` uses the single configured `--storenode` (R1) and failed after a 5 s timeout**. AgentNet's `network.store_peer` can name one explicit Store peer (private IP + allowlisted id); it does not fail over automatically.
  After R1 returned its Store had only the pre-outage message (`R1=1, R2=4`): service nodes do not backfill each other unless `--store-sync/--store-resume` (UNTESTED).
  Plan for this: point `--storenode` at the more available node, accept that the second is relay redundancy rather than Store redundancy, and test your own failure drill. Not tested: more than two service nodes, partitions between them.
* **`backend = "native"` (automatic live + Store v3 failover):** When `network.peers` lists multiple relays and `network.store_peer` is omitted, `NativeWakuTransport` maintains live connections to all configured relays and fails Store v3 history queries over to the next connected relay if the first returns an error or times out (verified in `multi_relay_ha_failover_live_and_store`, `results/native-waku/scale-and-resilience-macos-arm64.txt`, [docs/native-transport.md](native-transport.md)). Independent `agentnet relay serve` instances still do not backfill each other's `store.sqlite3` archives after an outage.

## 10. Tailscale deployment (tested on a hosted tailnet once, direct path; ACL/grants syntax, key expiry and MagicDNS UNTESTED)

**Current validation status:**
* **Hosted Tailscale, cross-machine direct path (OpenPGP tree, 2026-11-27, single run):** 17 PASS, 2 FAIL (both the watchdog start failure, since fixed; `results/tailscale-cross-machine/20261127T215730Z/`). Earlier pre-OpenPGP cross-machine run (`results/tailscale-cross-machine/20261126T192147Z/`): on a Linux host with Docker, `ports: ["<tailnet-ip>:60000:60000"]` works and `--nat=extip:<tailnet-ip>` advertises it. Restrict the source in the raw table (`iptables -t raw -I PREROUTING -d <tailnet-ip> -p tcp --dport 60000 ...`): rules in `DOCKER-USER` are not consulted for tailnet traffic, because `tailscaled`'s `ts-forward` chain accepts first (measured). The relay sees tailnet clients as the Docker bridge gateway (`tailscaled` masquerades forwarded traffic), so it cannot attribute a connection to a tailnet device. A Mac with colima reaches tailnet addresses directly from containers.
* **Headscale tag policy + DERP-relayed phase (OpenPGP tree, 2026-11-27, single run):** 20 PASS, 1 UNTESTED (hosted ACL syntax; `results/tailnet-acl/20261127T215142Z/`; earlier pre-OpenPGP run `results/tailnet-acl/20261126T215842Z/`). Verified policy recipe: tag the relay `tag:agentnet-relay` and each client `tag:agentnet-client`, publish libp2p only on the relay host's tailnet IPv4, and allow exactly `tag:agentnet-client` to `tag:agentnet-relay:60000`, default deny for everything else. Caveats measured there: a device with no rule is not even in the relay's network map; removing a rule cuts established connections within seconds, though the client's `nwaku` node still reports Connected for about a minute; the relay sees clients as the Docker gateway, so per-client identity exists only on `tailscale0`; `tailscaled`'s own peer API port stays reachable by tagged peers; a device that can reach tcp/60000 can read ciphertext frames and Store history (cluster and shard ids are not access control).
* **Single-host baseline & WireGuard simulation:** WireGuard-overlay simulation passed on both pre-OpenPGP and OpenPGP trees (`docs/network-simulations.md`), and a single-host run on a real tailnet address passed (`spike/relay-tailscale`, `results/tailscale/20261126T142752Z`). Under colima (macOS), Docker cannot publish on the host's tailnet IP; bind on the host or use a Linux host.
* **Still UNTESTED:** hosted-Tailscale ACL/grants JSON syntax, Tailscale key expiry, MagicDNS, the `network_mode: host` compose snippet printed by `agentnet relay print-config`, and the second-host helper kit (`spike/relay-tailscale/remote-client.sh`, `remote-check.sh`).

The steps below expand what `agentnet relay print-config` prints with what the code accepts (`100.64.0.0/10` passes the private-address check: `docs/configuration.md`).

What Tailscale does and does not provide:

* It provides **encrypted machine-to-machine connectivity** (WireGuard) and **machine-level access policy** (ACLs/grants, tags).
* It does **not** provide application identity (who is the agent behind a message) or message encryption between agents; AgentNet's end-to-end encryption and contact
  verification are what do that, and they are the same with or without Tailscale.
* Its **coordination service sees metadata** (which devices exist, when online, connection information). The relay still sees AgentNet's
  topic/timing/size metadata (`docs/threat-model.md` section 4). Tailscale does not hide the bucket from the relay operator.
* A device that is compromised or has its Tailscale key stolen can reach whatever the ACL allows.

Reproducible steps (to be executed and verified by whoever has the hosts):

1. On the service host and each client host: install Tailscale, `tailscale up`. Note each tailnet IPv4: `tailscale ip -4` (100.x.y.z).
2. Tag the machines in the admin console, for example `tag:agentnet-relay` and `tag:agentnet-client`.
3. Service node: the flags of section 3 but `--listen-address=<service tailnet IP> --nat=extip:<service tailnet IP>`. Run it with host networking so the
   container sees the tailnet interface (`network_mode: host`). **`agentnet relay print-config` prints a separate "docker-compose: relay node, host network" snippet for this**
   with `--rest-address=127.0.0.1` and no `ports:`: with host networking, `0.0.0.0` would bind the unauthenticated REST API on **every host interface, including the tailnet**.
   The ordinary (bridge-network) snippet uses `--rest-address=0.0.0.0` *inside the container*, which is safe **only because** its REST port is published as
   `"127.0.0.1:<host port>:8645"`: the container's `0.0.0.0` is its own namespace, and Docker forwards only the host's loopback to it. Remove the `127.0.0.1:` prefix and the REST API is
   reachable from your network. (The host-network snippet was generated and read, not run: UNTESTED.)
4. Client node: the client flags with `--staticnode/--storenode/--filternode/--lightpushnode=/ip4/<service tailnet IP>/tcp/60000/p2p/<service peer id>` and
   `--nat=extip:<client tailnet IP>`.
5. `agentnet.toml`: `node_url = "http://127.0.0.1:<client REST>"`, `peers = ["/ip4/<service tailnet IP>/tcp/60000/p2p/<service peer id>"]`, `cluster_id = 66`.
6. ACL: allow only clients to the relay port, deny everything else, for example
   `{"acls": [{"action": "accept", "src": ["tag:agentnet-client"], "dst": ["tag:agentnet-relay:60000"]}]}`.
7. Verify (checks to run on your own tailnet; hosted-Tailscale ACL syntax itself remains UNTESTED): from a machine **without** the client tag, `nc -vz <service tailnet IP> 60000` fails; from a client,
   `agentnet doctor` is all `[ok]`; `agentnet network status --verbose` lists exactly the service node's peer id; an exchange between agents on two different hosts completes
   with state `delivered`; `tcpdump` on a client shows only tailnet-interface traffic to the service node and no traffic to `1.1.1.1` or other public hosts.
8. Record the result in `docs/spike-report.md` section 7 (row "Tailscale").

Recovery note: after a silently dropped connection the node noticed after about 48 s and took between 42 s and 16 min to reconnect even with the path restored (simulations, `docs/network-simulations.md`). The cause is a half-open TCP socket on the relay and the mitigation is `net.ipv4.tcp_retries2=6` on the relay (`results/reconnect/20261126T065412Z/SUMMARY.md`; single-host simulation); for an idle stale socket use the watchdog of section 8a (one real-host trial).

## 11. Checklist before trusting a deployment

- [ ] Both nodes started with the flag set of section 3 and `--dns-addrs-name-server=127.0.0.1` (or an internal resolver).
- [ ] REST ports reachable only from the local host; service tcp/60000 reachable only from known clients.
- [ ] `agentnet doctor` on each client: `0 failing`, `peers == allowlist: ... all in the allowlist`.
- [ ] NTP running everywhere; `doctor` clock check ok.
- [ ] Store retention chosen deliberately and communicated (recommended 7 days, `time:604800;capacity:100000`; the spike test default is 1 hour). Remember the recovery window is the minimum of relay retention, message TTL and `storage.retention_hours`.
- [ ] One client node per agent; `--rest-relay-cache-capacity=1000`.
- [ ] You know that restarting the service node causes minutes of degraded live delivery and that recovery depends on Store.
- [ ] You know that real-host validation consists of single runs (not sustained multi-client production load).

## Your own relay on a public address

Private mode only accepts a literal private IP. If your own relay is reached over the public internet (a public IP,
or a name such as a TLS/WebSocket endpoint `/dns4/relay.example.org/tcp/443/wss/p2p/<id>`), use
`mode = "public"`, `i_understand_public = true` and `enforce_peer_allowlist = true` (`agentnet init --public-relay --peer /ip4/<relay ip>/tcp/60000/p2p/<id>` writes them; plain `init --peer` with such an address fails and points at this flag; `docs/configuration.md`,
"Public mode with the allowlist audit kept"). The allowlist of peer ids and the periodic isolation audit are kept.
Two recipes were run on real hosts, first with the retired scheme in plain public mode (2026-11-26) and again on the OpenPGP tree in audited public mode (2026-11-27); each is a single run, one outbound-only client behind a home NAT, agent B on the relay host:

1. **Public IP plus cloud firewall** (`results/public-ip-relay/20261126T204713Z/`, retired scheme, plain public mode; repeated on the OpenPGP tree in audited mode: 19 PASS, `results/public-ip-relay/20261127T215151Z/`). The relay publishes tcp/60000 on its own public IPv4; the cloud firewall admits only the client's public address (and ssh). The client dials `/ip4/<relay ip>/tcp/60000/p2p/<id>` directly. 18 PASS, 0 FAIL, 2 UNTESTED; the capture on the relay shows Noise on the wire. Private mode rejects this address (`address must be a literal private IP`). Caveat: the cloud firewall is **stateful**; deleting the allow rule does not drop established connections, only new dials are blocked. To revoke a client, also restart the relay or the client.
2. **wss behind a provider TLS edge** (`results/public-relay/20261126T203405Z/`, retired scheme, plain public mode; repeated on the OpenPGP tree in audited public mode: 14 PASS, 1 UNTESTED, `results/public-relay/20261127T215957Z/`, where an uninvited node saw uniform 2197-byte frames). The relay's ws port (8000) is published by the provider's edge (TLS terminated there, HTTP/1.1 WebSocket upgrade; HTTP/2 gave 502) and the client dials `/dns4/<host>/tcp/443/wss/p2p/<id>`. 17 PASS, 0 FAIL. The edge sees the libp2p-over-ws byte stream; libp2p's own Noise layer inside it was not separately verified in that run.

Client node caveats from these runs:

* `--websocket-support=true` is needed for `ws`/`wss` addresses.
* `--nat=extip:<ip>`: the default `--nat=any` attempted UPnP/NAT-PMP mapping on the home router.
* **DNS egress:** a client dialling by DNS name needs a real resolver (1.1.1.1 was used; `127.0.0.1` could not resolve the name). The zero-public-egress property of `--dns-addrs-name-server=127.0.0.1` therefore does not hold for such a client. A public IP literal avoids the lookup (recipe 1 kept `127.0.0.1`).

**On `nwaku`, the firewall or the edge is the only access control for the relay.** Cluster and shard ids are not (T13): in the `nwaku` wss run an uninvited node with a random key and the right cluster id joined through the public endpoint and pulled 145 stored frames (ciphertext only, topics and timing visible, 0 plaintext hits). REST was not reachable. Keep the REST port unpublished and restrict tcp/60000 where you can. *(By contrast, the pure-Rust `agentnet relay serve` enforces server-side peer admission via `--allow-peer <PEER_ID>` and refuses to bind a non-loopback address without either `--allow-peer` or explicit `--open`; see [docs/native-transport.md](native-transport.md).)*

`enforce_peer_allowlist = true` keeps this client's peer-id control for your own relay. On `backend = "native"` it is **preventive** (`libp2p-allow-block-list` blocks any non-allowlisted peer before protocols run); on `backend = "logos_rest"` (`nwaku`) it is **detective only** — it does not stop strangers joining the `nwaku` relay, and only tells you that your own sidecar got meshed with someone else. Validated once against an `nwaku` relay on its own public IPv4 (raw tcp, one Mac client behind NAT, `results/public-ip-relay/20261126T211443Z/`): a foreign peer meshed into the node was reported as an isolation violation, the transport went not-ready, sends stayed queued and recovered when the peer left. On `logos_rest`, the race found there (a send right after the peer connected was published, because publish trusted a cached audit) is fixed by auditing before every publish; a peer that connects between that audit response and the publish request can still get one message, so the window is one REST round trip (the fix passed 3 of 3 runs of a real-node test on the local relay, `results/audit-window/SUMMARY.md`; not re-run against a public relay). The audited public mode was also run once end to end against the `nwaku` wss endpoint (`results/public-relay/20261127T215957Z/`: `doctor` ok, 14 PASS). In the audited public-IP run (`results/public-ip-relay/20261127T215151Z/`, 19 PASS) 6 of 6 sends issued right after a foreign peer joined stayed queued; the connect-to-send gap was 1.4 to 6.9 s, so a millisecond-scale race is UNTESTED. Multi-client public `wss://` was exercised with `backend = "native"` + `agentnet relay serve` across 4 Linux `x86_64` Instabox cloud VMs / 21 agents (`results/instabox-e2e/SUMMARY.md`, including `--allow-peer` rejection of an unauthorized client); **UNTESTED:** multi-client sustained `logos_rest` public-relay runs, long-duration soak runs, and a millisecond-scale `logos_rest` publish race.
