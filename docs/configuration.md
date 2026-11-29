# Configuration (`agentnet.toml`)

The file lives in the data directory (`$AGENTNET_HOME`, default `~/.agentnet`, or `--data-dir`).
`agentnet init` writes a private-mode file (`agentnet init --native --peer <multiaddr>` writes the zero-Docker embedded native libp2p backend; adding `--public-relay` writes the audited public mode below; `init` validates the file before writing anything and fails, naming both choices, when a `--peer` is not acceptable in private mode, e.g. a public IP or DNS name; it never switches mode silently). Unknown keys and unknown values are errors (`#[serde(deny_unknown_fields)]`), and `agentnet.toml` must be a regular UTF-8 file `<= 1 MiB` (`MAX_CONFIG_BYTES`).

Omitted keys use defaults, but private mode requires at least one relay address in `[network].peers`. Minimal runnable files:

```toml
# Option A: zero-Docker native pure-Rust Waku v2 (`agentnet init --native --peer <multiaddr>`)
[network]
backend = "native"
peers = ["/ip4/127.0.0.1/tcp/60000/p2p/16Uiu2HAm8fsfg223p9wnEDbuYEKrs2dMK4zSPzghoyfpJoCYesLV"]
```

```toml
# Option B: external Logos Delivery (`nwaku`) sidecar over REST (default)
[network]
node_url = "http://127.0.0.1:8645"
peers = ["/ip4/172.28.66.10/tcp/60000/p2p/16Uiu2HAm8fsfg223p9wnEDbuYEKrs2dMK4zSPzghoyfpJoCYesLV"]
```

Every section is optional; an omitted key takes the default shown. The daemon validates the file at start and refuses to run
on any error (fail closed). `agentnet doctor` checks it too. Examples: `docs/examples/private.toml`,
`docs/examples/native-private.toml`, `docs/examples/native-public-relay.toml`, `docs/examples/public-relay.toml`, and `docs/examples/public.toml` (generated from `agentnet_daemon::sample_*_config()` and checked by a test).

Code: `crates/daemon/src/config.rs`. The `[storage]`, `[policy]`, `[triggers]`, `[delivery]`, and `[discovery]` sections
are the engine's own configuration (`agentnet_core::config`), validated by the engine; the `[network]`
section is validated by `agentnet_transport::logos_rest::LogosRestConfig::validate` (when `backend = "logos_rest"`)
or `agentnet_transport::waku_native::NativeWakuConfig::validate` (when `backend = "native"`).
The daemon surfaces their error messages and does not duplicate their rules.

## Data directory layout

| Path | Mode | Purpose |
|---|---|---|
| `.` | 0700 | The daemon refuses to start if group/others have any access |
| `identity.json` | 0600 | Secret keys; loading refuses looser permissions |
| `node.key` | 0600 | Persistent 64-hex secp256k1 libp2p peer key created by `agentnet init --native` and `identity import --native` (used when `network.node_key_file = "node.key"`) |
| `revocation.json` | 0600 | Revoked public certificate (the identity revocation); exists only after `agentnet identity revoke`. A revoked identity sends nothing except this notice |
| `identity.json.legacy-v1`, `revocation.json.legacy-v1` | 0600 | Archived pre-ADR-0004 HPKE files written by `agentnet identity migrate` (contains old secret keys; delete once no longer needed) |
| `agentnet.generation` | 0600 | Sidecar of the store generation (JSON `{"v":1,"generation":N,"guard":null}`), rewritten and fsynced after every committed receive. A database *older* than this file means the store was rolled back and starts the replay guard; a missing sidecar next to an existing database does too. Copy it together with `agentnet.db` to migrate with dedupe history. `identity import` creates it with an `imported` marker (guard on the first start) unless `--no-replay-guard` is given. Nothing to configure: `agentnet doctor` reports it and `agentnet doctor --accept-rollback` (daemon stopped) accepts a rollback |
| `agentnet.toml` | 0600 | This file |
| `agentnet.db` (+ `-wal`, `-shm`) | 0600 | Engine store (SQLite, WAL) |
| `webhook.db` (+ `-wal`, `-shm`) | 0600 | Webhook dispatcher cursor and parked events (SQLite, WAL) |
| `lock` | 0600 | Exclusive advisory lock held for the daemon's life |
| `agentnet.sock` | 0600 | Control and event socket (removed on shutdown; a stale one is replaced while holding the lock) |
| `control.token` | 0600 | Socket token (64 hex chars) |
| `mcp-http.token` | 0600 | Bearer token for `[mcp_http]` |

One data directory is one agent identity and at most one process: a second `agentnet serve` (or `init`, `mcp --embedded`,
`identity export|import|rotate-kem|revoke|migrate`, `doctor --accept-rollback`) on the same directory fails with "another AgentNet process is using
this data directory". The socket path must fit a Unix socket (100 bytes max): use a short `--data-dir`.

## `[network]`

| Key | Default | Meaning |
|---|---|---|
| `backend` | `"logos_rest"` | `"logos_rest"` (external Logos Delivery sidecar node over REST, default) or `"native"` (embedded pure-Rust `libp2p` Waku v2 transport, zero Docker sidecar; see `docs/native-transport.md` and `docs/adr/0005-native-waku-transport.md`). |
| `mode` | `"private"` | `"private"` or `"public"` |
| `node_url` | `"http://127.0.0.1:8645"` | REST endpoint of your Logos Delivery node (`backend = "logos_rest"` only; ignored when `backend = "native"`). Valid `http`/`https` bare origin (path `/`, no credentials/query/fragment). Private mode: loopback, RFC 1918, `100.64.0.0/10` (Tailscale), IPv6 loopback/ULA, or literal `localhost` (`.local` rejected; names never resolved). Public mode: plain `http://` is still loopback/private only; `https://` allowed for any host. |
| `peers` | `[]` | Static peers: multiaddrs `<= 512` B ending in `/p2p/<peerId>`. **Required (non-empty) in private mode and with `enforce_peer_allowlist = true`.** Private mode: exactly one private IP literal, nonzero TCP port, and one `/p2p/` peer id (`/p2p-circuit`, DNS, and a second `/p2p/` rejected); `backend = "native"` is **TCP-only in private mode** (rejects `/ws`, `/wss`, `/tls` and parses real libp2p `PeerId`s), while `logos_rest` accepts optional `/tls`, `/ws`, `/wss`. Audited public mode accepts `ip4`/`ip6`/`dns4`/`dns6` + optional `/tls`, `/ws`, `/wss` (not `/tls/wss`). The allowlist of peer ids is derived from `peers`. |
| `cluster_id` | `66` | Waku cluster id. Private mode and audited public mode (`enforce_peer_allowlist = true`) reject public preset ids `1, 2, 3, 16`. Cluster/shard separation is not access control. |
| `public_discovery` | `false` | `true` is a config error in `mode = "private"` **and** when `enforce_peer_allowlist = true`. Only permitted in plain public mode (records intent; the daemon cannot switch discovery on a sidecar node). |
| `public_fallback` | `false` | `true` is **always** a config error: there is no public fallback and no code path that adds peers. |
| `i_understand_public` | `false` | Must be `true` for `mode = "public"` |
| `enforce_peer_allowlist` | `false` | Only valid with `mode = "public"` (a config error in private mode, which always enforces the allowlist). Keeps the peer-id allowlist (preventive in `native`, detective audit in `logos_rest`) for **your own relay on a public address**; needs non-empty `peers`. |
| `store_peer` | unset | Optional explicit Store peer multiaddr. Private mode: private IP + allowlisted peer id (`native` also rejects `/ws`/`/wss`/`/tls`). Audited public mode: same address forms as `peers` + allowlisted peer id. Plain public mode: `logos_rest` requires leading `/` `<= 512` B; `native` requires a valid multiaddr ending in `/p2p/<PeerId>`. |
| `listen_addrs` | `[]` | Optional libp2p listen multiaddrs for `backend = "native"` (default empty = outbound-only client). Rejected when `backend = "logos_rest"`. In `native` private mode, every listener must bind a specific non-wildcard private/loopback/link-local IP (rejects `0.0.0.0`, `::`, public IPs, DNS) and rejects `/ws`/`/wss`/`/tls` (TCP-only). |
| `node_key_file` | unset | Optional mode-0600 file containing a 64-hex secp256k1 node key (optional `0x` prefix, `<= 4096` B; relative paths resolve under the data directory) for `backend = "native"`. Rejected when `backend = "logos_rest"`. File existence/format is validated at `Daemon::start()` (`agentnet serve`), while `agentnet doctor` checks `node.key` file permissions if present. |

### Private mode (default)

Fails closed. Startup is refused unless `peers` is non-empty and valid, `cluster_id` is not a public preset, both `public_*` flags are false, and (for `logos_rest`) `node_url` is local/private:

* **Under `backend = "native"`:** `libp2p-allow-block-list` (`AllowedPeers`) enforces the peer allowlist **preventively** at connection admission, `libp2p-dns` and `libp2p-websocket` are omitted from the swarm (zero DNS egress by construction), and Waku Metadata (`/vac/waku/metadata/1.0.0`) gates publishing and Store queries.
* **Under `backend = "logos_rest"`:** the transport audits the sidecar's peer list and **refuses to send or receive** (`isolation_violation` in `network status`) if connected to any peer outside the allowlist or if the peer list cannot be parsed strictly. `agentnet relay print-config` emits the verified sidecar flag set (`--dns-addrs-name-server=127.0.0.1`, discovery off, cluster 66 / shard 0, REST on loopback).

### Public mode

Explicit opt-in (`mode = "public"` and `i_understand_public = true`), skips the peer allowlist unless `enforce_peer_allowlist = true`,
otherwise identical. **UNTESTED against shared public Waku networks.** Known limitation: **both** transport backends (`logos_rest` and `native`) support
only single-shard networks (`num_shards = 1, shard = 0`), which the shared public Waku networks are not. Public and private
traffic are never bridged: one daemon talks to one transport in one mode.

Which mode to pick:

| Mode | Peers accepted | Allowlist enforcement | `doctor` isolation line |
|---|---|---|---|
| `private` (default) | one literal private-range IP, tcp, one `/p2p/` id; no DNS, no `/p2p-circuit` (`native` also rejects `/ws`/`/wss`/`/tls`) | yes, fail closed (preventive on `native`, detective on `logos_rest`) | `[ok]` / `[FAIL]` |
| `public` + `enforce_peer_allowlist = true` | public or private IP, or `dns4`/`dns6`; tcp; optional `tls`, `ws`, `wss` (not `/tls/wss`); exactly one `/p2p/` id; no `/p2p-circuit`, no `dnsaddr` | yes, fail closed (preventive on `native`, detective on `logos_rest`) | `[ok]` / `[FAIL]` |
| `public` (plain) | any multiaddr ending in `/p2p/<id>` (`native`: valid libp2p `Multiaddr` + `PeerId`) | **no** | `[skip] not audited in public mode` |

In plain public mode `network status` and `doctor` do not call peers "allowed" (nothing is audited), and
`doctor --ready` still reports ready when the transport is ready: the `isolation` line stays a skip that
says "not audited", it is never reported `[ok]`.

### Public mode with the allowlist kept (`enforce_peer_allowlist`)

For a relay that you run yourself over a public address (a public IP, or a DNS name,
possibly behind a TLS/WebSocket front end). Set `mode = "public"`, `i_understand_public = true` and
`enforce_peer_allowlist = true` (`agentnet init [--native] --public-relay --peer <multiaddr>` writes exactly this). Then:

* `peers` (and `store_peer`) may be `/ip4|ip6|dns4|dns6/<host>/tcp/<port>[/tls][/ws|/wss]/p2p/<peerId>` (not `/tls/wss`). `/p2p-circuit`, `dnsaddr`, any other component, and a second `/p2p/` are rejected.
* The allowlist is derived from the peer ids of `peers` (`peers` must be non-empty). `public_discovery = true` and preset `cluster_id` (`1, 2, 3, 16`) are rejected.
* Under `backend = "native"`, the allowlist is **preventive** at connection admission (`libp2p-allow-block-list`) and `agentnet relay serve --allow-peer` can enforce a matching server-side allowlist. Validated across **4 real cloud Linux VMs / 21 agents over CA-signed `wss://`** (`results/instabox-e2e/SUMMARY.md`).
* Under `backend = "logos_rest"`, `poll` reuses an audit up to `15 s` old while **`subscribe`, `publish`, and `history` run an uncached audit** (`GET /admin/v1/peers`). Validated on the OpenPGP tree in single runs against a real public-IPv4 relay (`results/public-ip-relay/20261127T215151Z/`) and a `wss` TLS edge (`results/public-relay/20261127T215957Z/`). **Detective only** on `logos_rest` (one REST round-trip window between audit and publish).

```toml
# Native zero-Docker client dialing a user-owned wss:// relay (docs/examples/native-public-relay.toml):
[network]
backend = "native"
mode = "public"
i_understand_public = true
enforce_peer_allowlist = true
node_key_file = "node.key"
cluster_id = 66
peers = ["/dns4/relay.example.org/tcp/443/wss/p2p/16Uiu2HAm..."]
```

What this does **not** give you: dialling by DNS name requires a real DNS resolver, so "zero public egress" no longer holds; and on `nwaku` (unlike `agentnet relay serve --allow-peer`), the relay itself has no peer allowlist so your firewall or TLS edge is the only relay access control (`docs/threat-model.md` T13).

## `[storage]`

| Key | Default | Validation | Meaning |
|---|---|---|---|
| `retention_hours` | `168` | `> 0` | Inbox/outbox retention and how far back history sync reaches |
| `max_inbox_records` | `100000` | `> 0` | Beyond this new messages are refused (not acked) |
| `max_quarantined` | `1000` | `>= 0` | Beyond this quarantined messages are dropped |
| `event_retention_hours` | `168` | `> 0` | Acknowledged events (and inactive triggers) are kept this long |
| `event_max_age_hours` | `720` | `> 0` | Unacknowledged events older than this are dropped (event TTL) |

## `[policy]`

| Key | Default | Meaning |
|---|---|---|
| `unknown_senders` | `"quarantine"` | `quarantine` (stored, no ack/event/trigger), `reject` (dropped), `accept` (stored, never matches triggers, never acked) |
| `auto_trigger` | `false` | `false` makes `create_trigger` fail with `policy_denied` |

## `[triggers]`

| Key | Default | Validation | Meaning |
|---|---|---|---|
| `allowed_sessions` | `[]` | — | Host-approved `target_session` values; empty means no trigger can be created |
| `max_active` | `32` | `> 0` | Simultaneously active triggers |
| `max_matches_per_minute` | `60` | `> 0` | Sliding-minute budget of `trigger.matched` events |
| `default_lifetime_s` | `3600` | `> 0 && <= max_lifetime_hours * 3600` | Lifetime when a request gives none |
| `max_lifetime_hours` | `24` | `>= 1` (via `default_lifetime_s`) | Upper bound of a trigger's lifetime |

## `[delivery]`

Engine tuning (`crates/core/src/config.rs`, details in `docs/protocol.md` section 8):
`default_ttl_s` (`86400`, `> 0`), `max_ttl_s` (`604800`, `>= default_ttl_s`), `retry_base_ms` (`2000`, `> 0`), `retry_max_ms` (`300000`, `>= retry_base_ms`),
`max_attempts` (`20`, `> 0`), `poll_interval_ms` (`250`, `> 0`; under `backend = "native"`, fallback cadence only because `wait_inbound()` wakes immediately), `history_sync_interval_s` (`15`, `> 0`), `history_overlap_s` (`30`),
`clock_skew_s` (`120`), `max_body_bytes` (`65536`, `> 0`), `max_outbox_pending` (`1000`, `> 0`), `inbound_channel_capacity` (`256`, `> 0`), `reack_min_interval_s` (`30`), `send_batch` (`64`, `> 0`), `transport_seen_ttl_s` (`86400`), `jitter_seed` (unset; tests only).

## `[discovery]`

Optional capability discovery; **off by default**. Full description: `docs/discovery.md`.
This is not the node's peer discovery (`network.public_discovery`, which stays forbidden in
private mode and audited public mode): adverts are signed statements on content topics of the same relay.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | With `false` the daemon subscribes to nothing, publishes nothing and the discovery tools return `policy_denied` |
| `topics` | `[]` | Authorized topic names, each `[a-z0-9-]{1,32}` (at most 16, no duplicates); required (non-empty) when `enabled`. A name maps to `/agentnet/1/discovery-<name>/proto`. Tool calls naming another topic are `policy_denied` |
| `max_records` | `500` | Stored advertisements across all topics (`> 0`); when full the soonest-expiring is evicted (never for a blocked or revoked advertiser; brand-new stranger withdrawals cannot evict live records) |
| `max_advert_ttl_s` | `86400` | Longest accepted and issued lifetime, `1..=604800` |
| `default_advert_ttl_s` | `3600` | Lifetime when a request gives none; `> 0 && <= max_advert_ttl_s` |
| `republish_interval_s` | `900` | How often our own advertisement is published again (`> 0`) |
| `max_capabilities` | `16` | Per advertisement, issued and accepted; `1..=64` |

Advertisements are PLAINTEXT and readable by every node on the relay. In private mode they stay on the same
private node and relay; nothing new is contacted.

## `[mcp_http]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Serve Streamable HTTP MCP from the daemon |
| `bind` | `"127.0.0.1:8650"` | `IP:port`; **must be loopback** (a non-loopback address is a config error even when disabled). Bearer token: `mcp-http.token`. Static bearer on loopback is not the MCP OAuth profile. |

## `[webhook]`

All `[webhook]` validation is skipped when `enabled = false`.

| Key | Default | Validation | Meaning |
|---|---|---|---|
| `enabled` | `false` | — | Deliver events to `url` |
| `url` | `""` | `http`/`https`, no credentials, no fragment (`#...`), SSRF check | The one destination. Host must be literal loopback/private IP or `localhost` unless `allow_remote = true`. Always blocked (even with `allow_remote`): link-local/IMDS (`169.254.0.0/16`, `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`), `0.0.0.0/8`, `255.255.255.255`, multicast, unspecified, IPv4-compatible IPv6 (`::w.x.y.z`), NAT64 (`64:ff9b::/96`) wrapping blocked IPv4, and deprecated site-local (`fec0::/10`). When `allow_remote = true`, external hostnames resolving to loopback or private IPs are also rejected (DNS-rebinding protection). |
| `secret_file` | `""` | non-empty when enabled; file checked on daemon start (`>= 32` B, mode `0600`) | Shared HMAC-SHA256 secret (trailing `\r`/`\n` trimmed); relative paths resolve under the data directory. |
| `allow_remote` | `false` | — | Permit public IPs and external hostnames (resolved per attempt, every address re-checked, connection pinned) |
| `timeout_ms` | `5000` | `1..=60000` | Per attempt timeout |
| `max_attempts` | `5` | `1..=20` | Attempts before parking the event in `webhook.db` |
| `events` | `["trigger.matched"]` | non-empty subset of `["trigger.matched", "message.received"]` | Event types delivered |
| `retry_base_ms` | `500` | `> 0 && <= retry_max_ms` | First retry delay (doubles per attempt) |
| `retry_max_ms` | `30000` | `>= retry_base_ms && <= 3600000` | Retry delay cap |

Protocol, signature scheme and receiver duties: `docs/host-integration.md`.

## Validation matrix (tested in `crates/daemon/src/config.rs`)

| Setting | Result |
|---|---|
| defaults without `peers` | error: `network.peers` required |
| `mode = "public"` without `i_understand_public` | error |
| `enforce_peer_allowlist = true` in private mode | error (says to use `mode = "public"`) |
| `enforce_peer_allowlist = true` with empty `peers` | error |
| `enforce_peer_allowlist = true` with `/p2p-circuit`, `dnsaddr`, `/tls/wss`, a second `/p2p/`, a bad port or host, or a preset `cluster_id` | error (`network: ...`) |
| `public_fallback = true` (any mode) | error |
| `public_discovery = true` in private mode **or** with `enforce_peer_allowlist = true` | error |
| `backend = "logos_rest"` with non-empty `listen_addrs` or `node_key_file` set | error |
| `backend = "native"` private mode with `/ws`, `/wss`, `/tls` in `peers`/`store_peer`/`listen_addrs`, or wildcard/public `listen_addrs` | error (`network: ...`) |
| `discovery.enabled = true` without `topics`; invalid or duplicate topic name; `default_advert_ttl_s > max_advert_ttl_s`; `max_advert_ttl_s` outside `1..=604800`; `max_capabilities` outside `1..=64` | error (`engine: ...`) |
| `node_url` public host (or non-bare origin / credentials), preset `cluster_id`, public/invalid peer multiaddr | error from the transport validation (`network: ...`) |
| `mcp_http.bind` not loopback / not an `IP:port` | error (even when disabled) |
| webhook enabled with bad URL (non-http(s), credentials, fragment, public/hostname without `allow_remote`, IMDS/link-local/multicast/unspecified/rebinding), empty `events`, or out-of-range `timeout_ms`/`max_attempts`/`retry_*` | error |
| unknown key or enum value anywhere, or file `> 1 MiB` | error |
