# AgentNet MVP architecture

Status: blueprint for Phase B, written by the lead after the Phase A spikes.
Evidence for each decision lives in `docs/spike/` and `docs/adr/`. Where this
document and the code disagree after implementation, the code plus
`docs/protocol.md` win and this file must be corrected.

## 1. Decisions carried over from the spike

| Area | Decision | Evidence |
|---|---|---|
| Transport | Pluggable `Transport` trait with two production backends: (1) default `LogosRestTransport` (`backend = "logos_rest"`) to a separately running Logos Delivery (`nwaku` v0.39.2) sidecar over loopback REST; (2) opt-in embedded pure-Rust libp2p Waku v2 `NativeWakuTransport` (`backend = "native"`, feature `waku-native`) + standalone `NativeWakuRelay` (`agentnet relay serve`) with zero Docker, event-driven `wait_inbound()` wakeup, and `take_recovery_needed()` recovery kick. | `docs/spike/notes-daemon-rest.md`, ADR 0001, ADR 0005, `docs/native-transport.md` |
| E2E encryption | **RFC 9580 OpenPGP** (ADR 0004, superseding ADR 0002): v6 Ed25519 certificate, X25519 encryption subkey, anonymous PKESK v6 + SEIPD v2 (AES-256/OCB), signed with an Intended Recipient Fingerprint, Padding packet; `sequoia-openpgp` 2.5.0 with default `crypto-openssl` (OpenSSL 3) or opt-in zero-OpenSSL `crypto-rust` (`allow-experimental-crypto` + `allow-variable-time-crypto`, static musl). libchat rejected. | `docs/adr/0004-openpgp-message-protection.md`, `docs/adr/0005-native-waku-transport.md`, `docs/spike/notes-openpgp.md`, `results/a2-openpgp/` |
| MCP | `rmcp = "=3.11.0"`, protocol 2026-07-28 (`server/discover`, `subscriptions/listen`) with SDK-provided legacy negotiation down to 2024-11-05. | `docs/spike/notes-mcp.md`, ADR 0003 |
| Storage | SQLite (`rusqlite`, bundled), WAL, every state transition in a transaction (engine schema v7). | this document |

## 2. Process model

```text
 MCP host ──stdio──> agentnet mcp ──┐ (thin client; or `mcp --embedded`)
 MCP host ──HTTP (loopback, bearer)─┤
 harness  ──event stream (UDS)──────┤
                                    v
                         agentnet serve  (daemon; single writer; owns identity + SQLite)
                          │                               │
     backend="logos_rest" │ (default, loopback REST)      │ backend="native" (embedded libp2p, zero Docker)
                          v                               │ TCP (private) or TCP+DNS+ws/wss (public)
               Logos Delivery node (sidecar)              │
                          │ libp2p                        │
                          v                               v
             user-owned relay / store node(s)  (wakuorg/nwaku OR `agentnet relay serve`)
```

* One data directory = one agent identity = at most one running daemon
  (exclusive advisory lock on `<data_dir>/lock`; a second instance exits with an
  error).
* Process lifecycle is not agent identity: `agentnet mcp` processes come and go;
  the identity, inbox, outbox, triggers and events live in the daemon's SQLite.
* Network egress: under `backend = "logos_rest"`, the daemon opens network
  connections only to `network.node_url` and (optionally) `webhook.url`. Under
  `backend = "native"`, `agentnet serve` directly opens libp2p TCP connections
  to the configured static/Store peers (plus DNS and `ws`/`wss` in `mode = "public"`,
  and optional `network.listen_addrs`) and optionally `webhook.url`.

## 3. Workspace

```text
crates/transport/     agentnet-transport  Transport trait, MockTransport, waku_common, LogosRestTransport ("logos-rest"), NativeWakuTransport & NativeWakuRelay ("waku-native")
crates/core/          agentnet-core       identity, contact records, envelope crypto, SQLite store, Node engine, triggers, events, AgentApi trait
crates/mcp/           agentnet-mcp        rmcp server over `Arc<dyn AgentApi>`
crates/daemon/        agentnet-daemon     config, lock, wiring, control+event socket (server and client), webhook, HTTP MCP, examples (`mock_harness`, `embed`, `bench_native`)
crates/cli/           agentnet-cli        the `agentnet` binary
tests/acceptance/     agentnet-acceptance acceptance driver (`scripts/acceptance.sh`)
tests/interop-rpgp/   interop-rpgp        independent rPGP RFC 9580 cross-check tests
scripts/              demo, acceptance, CLI help generation, benchmarking and probe scripts
```

Dependency direction: `transport` <- `core` <- `mcp` <- `daemon` <- `cli`.
`core` depends on `transport` with `default-features = false` (trait + mock only),
and never on `rmcp`, `reqwest` or any harness.

## 4. Identity and addresses

* One v6 OpenPGP certificate: Ed25519 primary key (certify + sign, no expiry) and an
  independent X25519 encryption subkey with an expiry (default 365 days). Keys are generated
  fresh; an old `an1` Ed25519 key is never reused.
* Address: `an2` + lowercase RFC 4648 base32 (no padding) of
  `fingerprint (32 bytes) || checksum (4 bytes)`; the fingerprint is the v6 fingerprint of
  the primary key. The checksum catches typos; it is not a security mechanism. A fingerprint
  pins a certificate but cannot verify anything by itself.
* Contact record (public, shareable): the public certificate (base64url of the binary
  certificate, at most 8192 bytes). First contact pins the fingerprint (`--expect`; without it the contact is added untrusted); later
  updates are MERGES (same primary key only; revocations accumulate; junk, third-party
  certifications and unbound subkeys are dropped). Alias and trust are local application data.
* Persistence: `<data_dir>/identity.json`, mode 0600, directory mode 0700.
  Secret keys live in the OpenPGP library's protected memory.
* Export / import: `agentnet identity export` writes an `age`
  passphrase-encrypted file (scrypt recipient); `import` restores it into an
  empty data dir. Migration = export, import, start. Running the same identity
  in two places at once is not supported (each would ack and dedupe
  independently); the lock only protects one data directory.
* Rotation and revocation (details and limits: `docs/protocol.md` section 9):
  `agentnet identity rotate-kem` adds a new encryption subkey (with an expiry) and retires the
  previous one with a standard subkey revocation; by default the retired secret keeps
  decrypting until `retention_hours` have passed, with `--revoke-previous` every earlier
  subkey is revoked as compromised and destroyed at once. At the next start the daemon sends
  the new public certificate to every Trusted contact (`contact.update`; they merge it) and
  the contacts re-seal their pending messages. `agentnet identity revoke` writes a standard
  key revocation (the revoked certificate) and the daemon then only delivers it
  (`identity.revoked`). There is no directory and no global revocation list: revocation reaches
  only peers that receive the notice. `agentnet identity migrate` converts a data directory of
  the retired HPKE format explicitly.
* The cryptography sits behind `agentnet_core::crypto` and the
  `MessageProtection` trait (`docs/crypto-interface.md`); the engine, transport,
  MCP server and daemon do not touch the cryptographic crates.

## 5. Message protocol

Specified normatively in `docs/protocol.md`. Summary:

* Payload (strict JSON in the Literal Data packet): `agentnet (2), message_id (UUIDv4),
  type, sender, recipient, created_at, expires_at, conversation_id?, correlation_id?, body,
  sender_cert?`.
* Types: `message`, `ack.received`, `task.request`, `task.result`, plus reserved
  system types `contact.update` and `identity.revoked`. Unknown types
  are stored as data with their type string; an unknown payload version is rejected.
* Seal: one OpenPGP message: PKESK v6 (anonymous) to every live encryption subkey of the
  recipient (after a certificate-level validity check), SEIPD v2 (AES-256, OCB) containing a
  one-pass signed Literal Data packet, a v6 signature with the Intended Recipient Fingerprint,
  and a Padding packet padding the inner packets to a power of two (min 1 KiB; unpadded if the
  padded size would not fit the node limit). Acks are padded to the size of the smallest ordinary message.
* Open (`docs/protocol.md` section 5): trial decryption with the live and retained subkeys, the
  fixed receiver policy (v6, SEIPD v2 AEAD, no compression/SKESK/PKESK v3, exactly one
  signature, signer == pinned certificate, Intended Recipient required), then payload schema,
  recipient, time window, then dedupe on `(sender, message_id)`. An unknown sender is
  authenticated by the certificate in the payload (self-certification only).
* Sender identity, type and all correlation data are inside the ciphertext.
  Visible to relays: content topic (inbox bucket), time, padded size, the
  publishing node's peer ID/IP.
* Inbox topic: `/agentnet/1/inbox-<hh>/proto`, bucket =
  `u16_be(fingerprint[0..2]) % 16` (a protocol constant; the fingerprint is already a hash).
  All agents of a bucket share a topic and trial-decrypt (k-anonymity within the
  deployment; bandwidth grows with bucket population).

### Delivery semantics

At-least-once delivery attempts with idempotent receipt; no global ordering.

Outbox states: `queued` -> `sent` (the local node accepted the publish — this is
*not* receipt) -> `delivered` (an authenticated `ack.received` from the recipient
arrived). Terminal alternatives: `failed` (permanent error such as oversize or
unknown recipient key), `expired` (TTL passed without ack).

* Retry: while not delivered and not expired, re-publish with exponential backoff
  (base 2 s, factor 2, cap 5 min, equal jitter: uniform in [c/2, c]), fresh Waku timestamp each time.
  Bounded by `expires_at` and `max_attempts`.
* Receive: `Node::run` establishes the live inbox subscription before starting
  history sync. On push-capable transports (`NativeWakuTransport`),
  `Transport::wait_inbound()` wakes the delivery loop immediately on each frame
  (`delivery.poll_interval_ms` is a fallback timer only); on `LogosRestTransport`
  and `MockTransport`, it polls every `delivery.poll_interval_ms` (default `250`).
  On `logos_rest`, the REST response is parsed incrementally (a bad or oversized
  frame is skipped and counted; complete frames before a broken tail are kept
  because the node drains the cache on read; bounds in `docs/relay-setup.md`).
  Store v3 catch-up runs at start, immediately when `Transport::take_recovery_needed()`
  signals a reconnect or live-queue overflow, and every
  `delivery.history_sync_interval_s` (default `15`), covering
  `[last_sync - overlap, now]` in `<= 24 h` windows back to `retention_hours`.
  Both paths feed one bounded channel; a transport-hash cache drops repeats
  before decryption.
* An accepted inbound message is persisted (inbox row + dedupe row + event rows +
  trigger consumption, one transaction) **before** any notification and before the
  ack is queued. Acks are ordinary sealed envelopes of type `ack.received` with
  `correlation_id = message_id`; acks are never acked. A duplicate of an already
  persisted message re-queues the ack (the first may have been lost) but creates
  no inbox row and no event.
* Unknown senders: `policy.unknown_senders = "quarantine"` (default) stores the
  message with `quarantined = true`; it is not returned by default reads, never
  matches triggers, emits no `message.received` event, and is not acked.
  `"reject"` drops it; `"accept"` treats it as normal.
* Read cursors are opaque strings wrapping a monotonically increasing local
  sequence number. Notifications are hints; clients recover by rereading from
  their cursor.

## 6. Networking modes

`[network] mode = "private"` is the default and fails closed:

* Under `backend = "logos_rest"`, `node_url` must be loopback, RFC 1918,
  CGNAT/Tailscale (`100.64.0.0/10`), IPv6 loopback/ULA, or literal `localhost`
  (mDNS `.local` names are rejected); anything else is a startup error. Under
  `backend = "native"`, `node_url` is ignored, `libp2p-dns` and `libp2p-websocket`
  are omitted from the private-mode swarm (zero DNS egress by construction), and
  `/ws`/`/wss`/`/tls` or wildcard `listen_addrs` are rejected.
* `peers` (static multiaddrs with peer IDs) is required.
  * Under `backend = "native"`, `libp2p-allow-block-list` (`AllowedPeers`)
    enforces the allowlist **preventively** at connection admission, and Waku
    Metadata (`/vac/waku/metadata/1.0.0`) gates publishing and Store queries.
  * Under `backend = "logos_rest"`, at start and periodically the daemon reads
    the node's peer list and **refuses to send or receive** (status
    `isolation_violation`) if the node is connected to any peer ID outside the
    allowlist, or if the node's cluster is a known public preset (`1, 2, 3, 16`).
    `poll` reuses an audit up to `audit_interval` old; **`subscribe`, `publish`
    and `history` each run an uncached audit** (`GET /admin/v1/peers`). The REST
    audit stays detective (one REST round-trip window between audit and publish;
    covered by unit tests and `results/audit-window/SUMMARY.md`).
* `public_discovery` and `public_fallback` must be false; setting either to true
  in private mode is a config error (`public_discovery = true` is also an error
  when `enforce_peer_allowlist = true`; `public_fallback = true` is always an
  error). There is no code path that adds peers.
* Under `backend = "logos_rest"`, the daemon cannot set the sidecar's flags;
  `agentnet relay print-config` emits the verified flag set and compose files,
  and the peer audit checks that the operator followed them. Under
  `backend = "native"`, the daemon configures and runs the embedded libp2p swarm
  directly, and `agentnet relay serve` enforces `--allow-peer` preventively on
  the relay side.

`mode = "public"` must be chosen explicitly, requires `i_understand_public = true`,
skips the peer allowlist unless `enforce_peer_allowlist = true` and is otherwise
identical. Audited public mode (`enforce_peer_allowlist = true`) was run against
user-owned relays on public IPs and CA-signed `wss://` edges on both `logos_rest`
(`results/public-ip-relay/20261127T215151Z/`, `results/public-relay/20261127T215957Z/`)
and `native` across 4 cloud VMs / 21 agents (`results/instabox-e2e/SUMMARY.md`);
shared public multi-shard Waku networks remain UNTESTED. Public and private
traffic are never bridged: one daemon has exactly one transport and one mode.

## 7. Host integration (events and triggers)

* Control/event socket: `<data_dir>/agentnet.sock` (mode 0600), newline-delimited
  JSON. Every connection starts with `hello {token}`; the token is
  `<data_dir>/control.token` (0600, random 32 bytes). Methods mirror `AgentApi`,
  plus `events.subscribe {since_cursor}` (replay then live stream),
  `events.ack {cursor}` and `changes.subscribe` (resource-change hints used by
  `agentnet mcp`).
* Event record: `event_id` (UUID), `cursor`, `event_type`
  (`message.received` | `trigger.matched`), `agent_id`, `message_id`,
  `trigger_id?`, `target_session?`, `timestamp`. No plaintext.
* Triggers are durable predicates: `sender?`, `type?`, `conversation_id?`,
  `correlation_id?`, `target_session`, `once`, `expires_at`, `since_cursor?`.
  Evaluated inside the inbox-insert transaction against authenticated,
  non-quarantined messages only; a `once` trigger is consumed atomically.
  `since_cursor` makes creation match already-persisted messages, closing the
  reply-before-trigger race.
* Off by default: `policy.auto_trigger = false` makes `create_trigger` fail with
  a policy error. When enabled the host config supplies
  `triggers.allowed_sessions`, `max_active`, `max_matches_per_minute` and
  `max_lifetime_hours`. Remote messages can never create triggers, change policy
  or set webhook targets.
* Optional webhook: one preconfigured URL, HMAC-SHA256 over
  `timestamp + "." + body` with a shared secret, `event_id` as idempotency key,
  5 s timeout, no redirects, bounded retries with backoff, loopback/private
  destinations only unless `allow_remote = true`.
  An event that exhausts its attempts is parked and the cursor advanced in one SQLite
  transaction (`webhook.db`); if that write fails the cursor stays and the event is retried.
* The daemon emits events. Whether to run inference is the harness's decision.

## 8. MCP surface

15 tools: `get_identity`, `send_message`, `read_inbox`, `get_message`,
`acknowledge_message`, `get_message_status`, `list_contacts`, `add_contact`,
`network_status`, `create_trigger`, `list_triggers`, `delete_trigger`, and the
optional, opt-in `advertise_agent`, `withdraw_advert`, `discover_agents`
(`docs/discovery.md`). Resources: `agentnet://identity`,
`agentnet://inbox`, `agentnet://outbox`, `agentnet://conversations/{id}`
(template), `agentnet://triggers`. Updates are sent only to listeners that asked
for the URI, only after persistence. stdio first; Streamable HTTP on loopback
with a bearer token, Host allowlist and Origin validation. A static bearer token
on loopback is not the MCP OAuth profile; remote HTTP exposure is out of scope
and refused by config.

## 9. Explicit non-goals for the MVP

Groups, multi-device, forward secrecy, a global directory or reputation (capability
discovery on the local relay exists only as the opt-in feature in `docs/discovery.md`),
task delegation tools, hybrid public/private gateways, direct client-to-client NAT
hole punching, Windows. *(Note: the original Phase A non-goal of a single static
binary including the node was subsequently met as an opt-in path by ADR 0005
`backend = "native"` + `--no-default-features --features crypto-rust`, verified
on static Linux musl; see `docs/native-transport.md`.)*
