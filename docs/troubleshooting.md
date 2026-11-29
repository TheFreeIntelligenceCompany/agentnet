# Troubleshooting

Quick symptom-to-fix map for common AgentNet setup and runtime issues. For full incident playbooks, see [docs/runbook.md](runbook.md).

Start any investigation with:

```sh
agentnet --data-dir <DIR> doctor --ready
```

---

## Build & startup

| Symptom | Cause | Fix |
|---|---|---|
| `cargo build` fails looking for OpenSSL / `openssl-sys` on macOS | Default `crypto-openssl` links Homebrew OpenSSL 3 via `OPENSSL_DIR` | Run `brew install openssl@3` and `export OPENSSL_DIR=$(brew --prefix openssl@3)` before `cargo build`. Alternatively, for a zero-OpenSSL build, pass `--no-default-features --features crypto-rust` (note the experimental/variable-time caveat in [docs/crypto-requirements.md](crypto-requirements.md)). |
| `cargo build` fails on Linux (`bindgen` / `libclang` / `openssl`) | Missing native build headers for default `crypto-openssl` | Install `libssl-dev libclang-dev clang pkg-config` (Debian/Ubuntu) or equivalents — or build with `--no-default-features --features crypto-rust` (needs only a C compiler for bundled SQLite; for static `x86_64-unknown-linux-musl` install `musl-tools` and `cmake`). |
| `socket path ... is too long for a Unix socket (100 bytes max)` | Unix domain socket path exceeds OS limit | Pick a shorter `--data-dir` (e.g. `~/.agentnet` or `/tmp/an-a`). |
| `another AgentNet process is using this data directory` (or relay dir lock error) | Only one daemon (or `mcp --embedded`, or offline maintenance command) can hold `<data-dir>/lock`; only one `agentnet relay serve` can hold `<relay-dir>/lock` | Stop the running daemon with `agentnet --data-dir <DIR> stop` first, use `agentnet mcp` (thin client) instead of `agentnet mcp --embedded`, or pick a distinct `--relay-dir`. |
| `data dir permissions` FAIL (`want 700` / `want 600`) | Group/other permissions on data directory or secret files (including `node.key`) | `chmod 700 <DIR>` and `chmod 600 <DIR>/*`. |
| `network.peers must list at least one static peer in private mode` | `agentnet init` was run without `--peer` | Add `peers = ["/ip4/<relay-ip>/tcp/60000/p2p/<peerId>"]` to `<DIR>/agentnet.toml` (see `agentnet relay print-config`). |
| `address must be a literal private IP` on `init` or `serve` | Relay is on a public IP or DNS/WSS hostname | Re-run with `agentnet init --public-relay --peer <MULTIADDR>` (or set `mode = "public"`, `i_understand_public = true`, `enforce_peer_allowlist = true` in `agentnet.toml`). |
| `this data directory uses the retired an1 format` | Old pre-ADR-0004 identity on disk | Stop the daemon and run `agentnet --data-dir <DIR> identity migrate` (generates a new `an2` OpenPGP identity and moves the old key to `identity.json.legacy-v1`). |

---

## Network & delivery

| Symptom | Cause | Fix |
|---|---|---|
| `cannot reach the Logos Delivery node` (`doctor` FAIL) | Sidecar container is not running or `network.node_url` port is wrong | Start the sidecar node (`spike/relay/scripts/up.sh` locally, or your compose file) and check `curl http://127.0.0.1:<port>/health`. |
| `transport ready` stays `false` after starting nodes | Fresh or restarted Waku node takes ~60 s to warm up the relay mesh; or relay isn't running | Wait with `agentnet --data-dir <DIR> doctor --ready --wait 120`. Check `docker logs <client>` and verify `peers` multiaddr matches the relay's `GET /info`. |
| `ISOLATION VIOLATION` / sends stay `queued` | Client node connected to a peer not in `network.peers` (e.g., discovery flag left on, or another process dialled a foreign peer) | Verify all discovery flags are `=false` (`agentnet relay print-config`), then restart the client node container so it drops the foreign peer. |
| Message stays `sent` and never becomes `delivered` | Recipient is offline, has not added you as a **trusted** contact (quarantined messages never send receipts), or Store clock skew > 20 s | 1. Ask recipient to check `agentnet quarantine list` and `agentnet contact list`.<br>2. Check `agentnet doctor` clock line on both hosts (NTP must be within 20 s of the relay).<br>3. Wait for the next history sync (`history_sync_interval_s`, default 15 s). |
| Recipient sees message in `quarantine list`, not `inbox` | Sender is unknown or `untrusted` (added without `--expect`) | Verify the sender's `an2...` address out of band, add/trust them (`agentnet contact add @sender.cert --expect <ADDR>` or `agentnet contact trust <ADDR> trusted`), then run `agentnet quarantine release <MESSAGE_ID>`. |
| `contact certificate is for an2..., not expected an2...` | Certificate file doesn't match the `--expect` address | You passed the wrong certificate file or wrong expected address. Re-verify out of band before retrying. |
| Offline messages not recovered after reconnect | Relay Store retention expired, message TTL expired, or host clock differed from relay by > 20 s | Check relay `--store-message-retention-policy` (recommended `time:604800;capacity:100000`), verify `doctor` `clock` and `history sync` checks. |
| Client locked out for 7–22 min after VPN/NAT drop (`nwaku` / `logos_rest`) | `nwaku` relay kept a half-open TCP socket | Set `net.ipv4.tcp_retries2=6` on the relay, and for idle stale sockets run `spike/relay-wireguard/scripts/stale-watchdog.sh` on the relay (see `docs/relay-setup.md` section 8a). *(On `backend = "native"`, bidirectional `libp2p-ping` tears down a silent blackhole in ~33 s on both ends without a watchdog.)* |
| `replay guard: ACTIVE` warning; older messages held | Store was rolled back, `agentnet.generation` was missing, or identity was imported via `identity import` | Wait for `max_ttl + clock_skew`, or if the restore/import was intentional, stop the daemon and run `agentnet --data-dir <DIR> doctor --accept-rollback`. |

---

## Native Rust Waku v2 (`backend = "native"` & `agentnet relay serve`)

| Symptom | Cause | Fix |
|---|---|---|
| `listen_addrs` or `node_key_file` rejected at startup | Set while `network.backend = "logos_rest"` | Switch `network.backend = "native"` (or `init --native`), or remove `listen_addrs` / `node_key_file` from `[network]`. |
| Private mode rejects peer or listener (`/ws`, `/wss`, `/tls`, `/dns4`, or `0.0.0.0`/`::`) | Private mode permits only literal private TCP IP multiaddrs (and no wildcard bind in `listen_addrs`) | Bind `listen_addrs` to a specific private IP (or omit it for outbound-only clients). For public IPs or `/dns4/.../wss/...`, initialize with `agentnet init --native --public-relay --peer ...`. |
| `node.key` permission or format error | `node.key` is not mode `0600` or not 64 hex characters (32-byte secp256k1 key) | `chmod 600 <DIR>/node.key`, or regenerate with `agentnet relay keygen` (only the 64-hex key goes in the file; whitespace is trimmed). |
| `refusing to bind non-loopback address without --allow-peer or --open` | Fail-closed relay admission on `agentnet relay serve` | Pass one or more `--allow-peer <CLIENT_PEER_ID>` flags (recommended for internet/shared networks) or explicitly pass `--open` on a firewalled private LAN. |
| `relay serve` rejects `/wss` listen multiaddr | `NativeWakuRelay` serves plain `/ws` and does not terminate TLS directly | Listen on `/ip4/127.0.0.1/tcp/8000/ws` and terminate TLS 443 in a reverse proxy (Caddy/nginx/Traefik); clients dial `/dns4/<host>/tcp/443/wss/p2p/<PEER_ID>`. |
| `relay serve` fails because `--node-key-file` does not exist | Unlike default `<relay-dir>/relay.key`, an explicit `--node-key-file` is never auto-created | Create the file first (`agentnet relay keygen` -> write 64-hex key, `chmod 600`) or omit `--node-key-file` to use `<relay-dir>/relay.key`. |
| `store archive belongs to pubsub topic ...` | Reusing `<relay-dir>/store.sqlite3` with a different `--cluster-id` or `--shard` | Keep one `--relay-dir` per `(cluster_id, shard)` pair, or move/remove the old `store.sqlite3` if starting a new cluster intentionally. |
| Relay Store returns `403 peer metadata not verified` or client drops peer immediately | Waku Metadata handshake failed (`cluster_id` / shard mismatch) or peer not in `--allow-peer` | Confirm both relay and clients use the same `cluster_id` (default `66`, shard `0`), and verify the client's `PeerId` is listed in `--allow-peer`. |
| Relay Store returns `503 relay store busy` | Store SQLite worker hit its `256`-request bounded queue or `16`-concurrent-query cap | Back off or reduce concurrent history queries; check disk I/O on the relay host. |
| `doctor` warns `backend drift` or `config drift` | `agentnet.toml` was edited while `agentnet serve` was running | Restart the daemon (`agentnet --data-dir <DIR> stop && agentnet --data-dir <DIR> serve`) so the running process matches the config on disk. |
| Offline history lost after restarting `agentnet relay serve` | Relay was started with `--memory-only` | Omit `--memory-only` and persist `--relay-dir` on durable storage so `store.sqlite3` survives restarts. |

---

## Triggers, discovery & MCP

| Symptom | Cause | Fix |
|---|---|---|
| `triggers are disabled by host policy` (exit 6) | `policy.auto_trigger = false` by default | Set `auto_trigger = true` under `[policy]` and add your session ID to `allowed_sessions = [...]` under `[triggers]` in `<DIR>/agentnet.toml`, then restart the daemon. |
| `discovery is disabled by host policy` (exit 6) | `[discovery]` is opt-in and off by default | Set `enabled = true` and `topics = ["your-topic"]` under `[discovery]` in `<DIR>/agentnet.toml`, then restart the daemon. Remember discovery adverts are plaintext on the relay. |
| MCP client fails to start `agentnet mcp` | Relative `agentnet` not on GUI host's `PATH`, or daemon not running | Put the **absolute path** to `agentnet` in `command` (e.g. `/Users/you/.../target/release/agentnet`), make sure `agentnet serve` is running (or pass `--embedded` if you have no separate daemon), and never mix `--data-dir` directories. |
| MCP tool returns `{"error":{"code":"unavailable",...}}` | `agentnet serve` is not running for that `--data-dir` | Start `agentnet --data-dir <DIR> serve`; the MCP thin client will reconnect automatically on the next tool call. |
