# Operations runbook

For someone running AgentNet. This file links to the detailed documents instead of repeating them. Every command below
exists in `docs/cli-help.txt`; where the documentation has no command for a task, the text says so.

## 1. Scope and status

AgentNet is a Rust MVP validated on **macOS arm64**, **Linux arm64** (including bare `alpine:3.20` static `musl`), **native Linux `x86_64`** (GitHub Actions CI + cloud VMs), single-host network simulations (`docs/network-simulations.md`), single cross-machine real-host runs (SSH tunnel, hosted tailnet, Headscale tag policy, public IP, public `wss` edge; `docs/spike-report.md` section 7), and a **4-VM / 21-agent Linux `x86_64` cloud `wss://` swarm** (`results/instabox-e2e/SUMMARY.md`). It is **not audited, not production-secure and not forward-secret — not intended for situations where cryptography is critical** (an **independent cryptographic review is required before any production use involving sensitive information**). Opting into the pure-Rust `crypto-rust` build additionally enables Sequoia's `allow-experimental-crypto` and `allow-variable-time-crypto` flags (`docs/crypto-requirements.md`). Direct client-to-client NAT hole punching (not part of the architecture), hosted-Tailscale ACL/grants syntax, multi-host distributed DDoS, third-party MCP hosts beyond `rmcp`/JSON-RPC harnesses, and the shared public multi-shard Waku network remain **UNTESTED**. This runbook itself is a write-up of the documented behaviour; none of the playbooks was drilled as a whole.

Pointers: `README.md` (limitations), `docs/threat-model.md`, `docs/native-transport.md`, `docs/acceptance.md` (what was run), `docs/relay-setup.md`.

## 2. Components and what runs where

AgentNet runs with either the **embedded native Rust Waku v2 transport** (`network.backend = "native"`, [docs/native-transport.md](native-transport.md)) or the **Logos Delivery sidecar adapter** (`network.backend = "logos_rest"`, [docs/relay-setup.md](relay-setup.md)):

| Component | Where | Notes |
|---|---|---|
| Relay + Store (`agentnet relay serve` **or** `nwaku` service node) | One (or more) host(s) all clients can reach | Pure-Rust `agentnet relay serve` (single binary, SQLite Store v3, `--allow-peer` admission, `/ws` behind TLS edge) **or** `wakuorg/nwaku` v0.39.2 (Docker, linux/amd64 only). Holds the Store retention window. Restrict tcp/60000 by firewall and/or `--allow-peer`. |
| Client node sidecar (`logos_rest` only) | Next to each agent, **one per agent** | Required only for `backend = "logos_rest"`. Its REST API (no authentication) is for `agentnet serve` only, on loopback. Sharing a sidecar between agents is unsupported. **Not used** with `backend = "native"`. |
| `agentnet serve` (daemon) | On each agent host | Owns the identity, SQLite inbox/outbox, delivery engine, control socket, optional webhook, loopback HTTP MCP, and (when `backend = "native"`) an embedded isolated libp2p Waku v2 swarm (`node.key`). One data directory = one identity = at most one process. |
| `agentnet mcp` | Started by the MCP host | Thin stdio client of the daemon. If the daemon is down, every tool returns `unavailable`. `--embedded` runs the daemon inside it instead. |

```
Native backend:    agentnet serve (embedded libp2p) --TCP or wss://--> agentnet relay serve (or nwaku)
Sidecar backend:   agentnet serve --REST (loopback)--> client node --libp2p--> service node (relay+Store)
```

Detail: `docs/native-transport.md`, `docs/relay-setup.md` section 1, `README.md` (Architecture).

## 3. First-time setup checklist

* **Zero-Docker native Rust setup (`backend = "native"`):** start `agentnet relay serve --listen /ip4/<relay ip>/tcp/60000 --relay-dir <dir> --allow-peer <peer_id>` (or `--open` on a firewalled LAN), then initialize each agent with `agentnet --data-dir <dir> init --native --peer /ip4/<relay ip>/tcp/60000/p2p/<relay peer id>` (add `--public-relay` for public IPs or `/dns4/.../wss/...`), start `agentnet --data-dir <dir> serve`, and gate readiness on `agentnet --data-dir <dir> doctor --ready --wait 30`. Full walkthrough: `docs/two-machine-quickstart.md` Option A and `docs/native-transport.md`.
* **Docker `nwaku` sidecar setup (`backend = "logos_rest"`):** details and verified flag set in `docs/relay-setup.md`. Print the flags and compose snippets for your addresses:

```sh
agentnet relay print-config --ip <relay ip> --peer-id <relay peer id> --client-ip <client ip>
```

1. Service node: start it with the verified flags (`--dns-addrs-name-server=127.0.0.1`, cluster id not 1, 2, 3 or 16, discovery off,
   REST on loopback, `--rest-relay-cache-capacity=1000`). Generate its key with `agentnet relay keygen` or `openssl rand -hex 32`; read its peer id from `relay keygen` or the
   node's `GET /info` (`docs/relay-setup.md` section 4).
2. Firewall: allow tcp/60000 on the service node only from known client addresses. Publish REST ports only on host loopback.
3. NTP on every host (the Store silently refuses messages more than 20 s away from its own clock).
4. Client node (`logos_rest` only), one per agent, with `--staticnode`/`--storenode` pointing at the service node.
5. Create the agent. Keep `--data-dir` short (the socket path must fit 100 bytes):

   ```sh
   # Native backend (no Docker/sidecar):
   agentnet --data-dir <dir> init --native --peer /ip4/<service ip>/tcp/60000/p2p/<peer id>
   # Or Logos Delivery sidecar backend:
   agentnet --data-dir <dir> init --node-url http://127.0.0.1:<client REST port> --peer /ip4/<service ip>/tcp/60000/p2p/<peer id>
   ```

   `init` prints the address (`an2...`) and the public certificate (the contact record). `--peer` is required before `serve`; the allowlist is derived from it.
6. Start the daemon: `agentnet --data-dir <dir> serve` (foreground; use your own supervisor to keep it running, none ships with the repo; gate its health check on `agentnet --data-dir <dir> doctor --ready --wait 30`).
7. Exchange contact records over a channel you trust, and bind each record to the address you obtained out of band:

   ```sh
   agentnet --data-dir <dir> identity show --json
   agentnet --data-dir <dir> contact add @<record file> --expect <address> --alias <name>
   agentnet --data-dir <dir> contact list
   ```

   Without `--expect` the contact is added **untrusted** with a warning (its messages follow the unknown-sender policy) and `--trust trusted` is refused; after verifying the address out of band run `contact trust <address> trusted` or add the record again with `--expect <address>`: for an existing untrusted contact with the same certificate this raises it to trusted and the output says `trust changed` (JSON `trust_changed: true`). A blocked contact is never raised this way (the output warns; use `contact trust` deliberately), and re-adding without `--expect` never changes trust.

8. Verify:

   ```sh
   agentnet --data-dir <dir> doctor
   agentnet --data-dir <dir> network status --verbose
   ```

9. Send a test message and wait for `delivered` (`agentnet send`, then `agentnet status <message id>`).
10. Back up the identity (section 7).

The same sequence in one transcript: `README.md` Quickstart, `results/audit/readme-quickstart-transcript.log` (single host).

## 4. Routine checks

Add `--data-dir <dir>` (or set `AGENTNET_HOME`) to each command; `--json` gives machine-readable output.

| Check | Command | Healthy |
|---|---|---|
| Everything | `agentnet doctor` | Exit 0 and `0 failing`. Lines `[ok  ]` for data dir permissions (including `node.key`), config, identity, encryption subkey, replay guard, daemon socket, backend/config drift (absent when matching), node reachable, clock (skipped on `native`), isolation, `peers == allowlist`, history sync, transport ready, local inbox database. |
| Ready to message | `agentnet doctor --ready [--wait <SECONDS>]` | Exit 0. Use this one in supervisors, scripts and CI (optionally with `--wait` to poll until ready); exit 7 and a `NOT READY` list on stderr otherwise. |
| Network | `agentnet network status --verbose` | `mode` private, `ready` true, no `isolation_violation` (human output `isolation: ok (peer allowlist audited)`, also in audited public mode where the `mode: public` line shows the mode; in plain public mode it prints `isolation: not audited (public mode)` and `--json` has `isolation_audited: false`), `connected_peers` 1 and the peer id equals your service node. Also shows queue counters (`outbox_queued`, `outbox_sent_unacked`, `inbox_unread`, `inbox_quarantined`, `events_unacked`, `active_triggers`) and webhook counters (`delivered`, `retries`, `parked`, `last_error`). |
| Outbox | `agentnet outbox --limit 20` | Messages end in `delivered`. Rows stuck in `queued` or `sent` need section 6.2. |
| One message | `agentnet status <message id>` | `queued`, `sent`, `delivered`, `failed` or `expired`. Only `delivered` (an authenticated receipt) means received. |
| Inbox | `agentnet inbox --unread` | Messages appear oldest first; `agentnet ack <id>` marks one processed locally and sends nothing. |
| Events | `agentnet events tail` (Ctrl-C to stop) | `message.received` / `trigger.matched` events, references only. Delivery is at-least-once: de-duplicate on `event_id`. |
| Quarantine | `agentnet quarantine list` | Empty, or only senders you expect. |

Notes:

* `doctor` always prints one `[warn] single instance` line (the same identity in two data directories cannot be detected). It is expected
  and counts as a warning, not a failure (`results/network-sim/wireguard/20261126T034919Z/evidence/doctor-a.txt`). If `agentnet.toml` was edited while `serve` is running, `doctor` also reports `[warn] backend drift` or `[warn] config drift` until the daemon is restarted.
* On `backend = "native"`, `node reachable` reports the embedded libp2p transport state (`[ok]` when daemon is running and backend matches), and `clock` prints `[skip]` (there is no sidecar REST `Date` header to compare against; NTP is still required so relay Store archives accept messages within the 20 s clock window).
* Exit 0 means no checks failed; warnings and skipped checks can still mean messaging is unavailable. For readiness use `agentnet doctor --ready` (or `--ready --wait <SECONDS>`): it prints the
  same report, and additionally exits 7 (with the reasons on stderr, one line per condition and what to do next) when the daemon socket is unavailable, the node
  is unreachable, the transport is not ready, the isolation audit fails or a required check was skipped or not run (`daemon socket`, `node reachable`,
  `isolation`, `transport ready`, `local inbox database`). In plain public mode (no `enforce_peer_allowlist`) `isolation` prints `[skip] not audited in public mode ...` and `peers == allowlist` is skipped; this one skip does not block `--ready` (it never claims isolation is ok), and `transport ready` does not call peers "allowed". Set `network.enforce_peer_allowlist = true` to audit your own public relay. Warnings such as `single instance` and `history sync` do not affect it; `--json` output is unchanged.
* `doctor` exit codes: 0 no failing check (with `--ready`: and ready), 7 at least one failing check (with `--ready`: or not ready). Other exit codes (3 daemon or node unavailable, 4 invalid configuration,
  6 refused by policy) are listed in `docs/cli-help.txt`.
* Logs go to stderr; `RUST_LOG` sets the level (default `warn`). There is no documented log file or metrics endpoint; the socket method
  `metrics` exists (`docs/host-integration.md` section 1.2) but has no CLI command.
* Healthy latency on the single-host test topology was sub-second to a few seconds for a warm path (`docs/acceptance.md`); on `backend = "native"` loopback benchmarks, send-to-receipt p50 is ~12–21 ms (`results/native-waku/bench-crypto-rust-wakeup-linux-x86_64.txt`); do not read either as a service level for real networks.

## 5. Start, stop, restart, upgrade

### Daemon

* Start: `agentnet --data-dir <dir> serve`. It takes the exclusive data-directory lock. A second `serve` (or `identity export|import|rotate-kem|revoke|migrate`,
  or `doctor --accept-rollback`) on the same directory fails with "another AgentNet process is using this data directory" and exit 1.
  A stale `agentnet.sock` is replaced while the lock is held.
* Stop: run `agentnet --data-dir <dir> stop` (calls the control socket's `shutdown` method and waits cleanly) or send Ctrl-C / SIGTERM (SIGTERM to exit took 11 to 252 ms in the acceptance runs, `docs/acceptance.md`).
* While the daemon is down nothing is polled. Queued messages stay in the outbox; inbound messages stay in the relay Store until the retention
  window ends. On restart the daemon catches up from Store and retries the outbox.
* The daemon refuses to start on any configuration error or if the data directory is readable by group or others.

### Native Rust relay (`agentnet relay serve`)

* Start: `agentnet relay serve --listen /ip4/<ip>/tcp/60000 --relay-dir <dir> [--allow-peer <peer_id> | --open]`. Takes an exclusive file lock on `<relay-dir>/lock` (unless `--memory-only`).
* Stop: Ctrl-C or SIGTERM (gracefully closes SQLite WAL and libp2p swarm).
* Restarting `agentnet relay serve` preserves `relay.key` (same `PeerId`) and `store.sqlite3` (unless `--memory-only`). Native clients redial with exponential backoff (`1 s` -> `30 s`, reset on connect) and typically re-establish live mesh delivery in `< 1 s` (`docs/native-transport.md`), unlike `nwaku`'s multi-minute cold mesh warmup.

### Sidecar node (`backend = "logos_rest"` only)

* Restart your container (for example `docker restart <client node>`, as `docs/relay-setup.md` section 4a does; use your own tooling).
* After the node is recreated, expect **about 62 s without live relay** between client nodes (3 of 3 trials, `docs/relay-setup.md` section 3a).
  A message sent in that window is accepted by the node but reaches the recipient through the sender's retries or the recipient's next
  Store sync (`delivery.history_sync_interval_s`, default 15 s). Delayed, not lost, inside the retention and TTL windows.
* Subscriptions live in the node's memory and are lost when the node restarts (`docs/spike/notes-daemon-rest.md`); whether and when the daemon re-registers them
  after a node restart was not checked for this runbook, so confirm with a test message. Never unsubscribe a content topic.
* Do not restart the node while time-critical traffic is flowing.

### Service node (relay)

* Restart it only deliberately. After a relay restart the client nodes reconnect through the adapter's redial (11.4 s in one measurement),
  but live relay delivery stayed broken for about 9 minutes in that observation and **can take minutes** (`docs/relay-setup.md` section 5).
  Recovery depends on sender retries and Store catch-up. Store data survives only if `/data` is a volume.
* Start order: service node, client node, then daemon.

### Upgrade

There is no documented upgrade or migration procedure and no tested path between versions: **UNTESTED**. The wire protocol is "not yet
frozen" (`docs/protocol.md`). A cautious sequence, which is an inference and not a tested procedure: back up the data directory (section 7),
stop the daemon, replace the binary, start the daemon, then run `agentnet doctor` and the other routine checks. Newer node releases than v0.39.2 are untested with the adapter.

## 6. Incident playbooks

### 6.1 Network not ready / peer allowlist violation (fail closed)

* **Symptom.** `network status` shows `ready` false and an `isolation_violation` such as "node is connected to N peer(s) not in the allowlist";
  `doctor` shows `[FAIL] isolation` and `[FAIL] peers == allowlist`; sends stay `queued`. Or `serve` refuses to start with a config error.
* **Likely cause.** The node is connected to, or remembers, a peer that is not in `network.peers` (for example the node was started without
  the verified flags, discovery is on, a second agent shares the node, or a wrong peer id was dialled earlier). Or the configuration is invalid
  (public IP or hostname in `peers`, preset cluster id, empty `peers`).
* **Check.** `agentnet network status --verbose` (peer ids), `agentnet doctor`, `agentnet relay print-config` to compare flags. Compare the
  listed peer ids with the `peers` in `agentnet.toml` (`docs/configuration.md`).
* **Action.** Do not loosen the allowlist. On `backend = "native"`, peer allowlisting is **preventive** (`libp2p-allow-block-list` blocks non-allowlisted peers before protocols run), so a config error is the usual cause — verify `peers`, `cluster_id`, and `mode` in `agentnet.toml`. On `backend = "logos_rest"`, fix the sidecar node: restart it with the verified flag set (peers are not persisted with
  `--peer-persistence=false`, so a restart clears stale entries; `docs/relay-setup.md` section 4a) and make sure only one daemon uses the node.
  For a config error, correct `agentnet.toml`; the daemon validates it at start. Reference run: `results/acceptance/20261126T014245Z/logs/step5-isolation.log`.
  Messages queue locally until the node is ready.

### 6.2 Messages stuck `queued` or `sent` without receipt

* **Symptom.** `agentnet status <id>` stays `queued` or `sent`; `outbox` grows.
* **Likely cause.** `queued`: the node or relay is not reachable (`ready` false), or the contact is unknown. `sent`: the frame was published but
  the recipient has not acknowledged: recipient daemon down, recipient inside the ~62 s cold mesh window, relay Store retention or the 20 s clock-skew
  rule prevents recovery, or the recipient quarantines or blocks you.
* **Check.** `agentnet network status` (ready, `outbox_queued`, `outbox_sent_unacked`); `agentnet doctor` (clock, node reachable); ask the
  recipient to run `agentnet quarantine list`, `agentnet contact list` and `doctor`.
* **Action.** Wait: the sender retries with backoff up to `max_attempts` 20, and `delivered` can take up to a minute or more after a node or relay
  restart. Fix `ready` first (6.1, 6.3, 6.4). Fix clocks (NTP). If the message reached its TTL it becomes `expired`/`failed`. Reuse the original idempotency key when retrying an uncertain send request.
  To create a new message after failure or expiry, use a new key or omit it. Reusing the old key returns the original message without resending.
  A missing receipt does not prove non-delivery. Recovery is bounded by the minimum of the relay Store retention, the message TTL and `storage.retention_hours`
  (`docs/relay-setup.md` section 6).

### 6.3 Node lost the relay and is slow to reconnect

> **`backend = "native"`:** Both `NativeWakuTransport` and `agentnet relay serve` run bidirectional `libp2p-ping` (`10 s` interval, `5 s` timeout, 3 failures -> disconnect). After a silent `iptables DROP` blackhole, both sides tore down the dead socket in **33 s** with zero stale sockets, zero `ss -K` watchdog, `< 1 s` reconnect after restore, and `1 s` Store v3 catch-up (`results/native-waku/blackhole-iptables-linux-arm64.txt`, [docs/native-transport.md](native-transport.md)). The remainder of this section applies to **`nwaku` (`backend = "logos_rest"`)**.

* **Symptom.** After a silent network failure (dropped tunnel, NAT mapping loss, firewall change) `network status` shows `ready` false with 0
  connected allowed peers, and messages stay `queued`.
* **Likely cause (measured in the single-host WireGuard simulation; real networks UNTESTED).** The client's node notices the dead path after about
  48 s (`Too many consecutive ping failures, node likely disconnected. Killing all connections`) and closes its connections, but the close
  never reaches the relay. The relay (nwaku) only pings peers it dialled itself, so it never notices; its kernel keeps a half-open tcp socket
  to the client and retransmits into the void. When the path returns, those retransmits reach the client's firewall, which drops them silently
  (default-deny, or a NAT/firewall mapping that has expired) instead of answering with a reset, so the relay's socket survives until its
  `tcp_retries2` runs out (15 by default; 1307 s = 21.8 min in the one trial that measured it). While it exists, every dial from the client completes the tcp handshake and the
  security handshake and is then closed by the **relay** with a FIN within about 10 ms (tcpdump on the client's tunnel interface,
  `results/reconnect/20261126T065412Z/evidence/b-wg0-tcpdump-two-redials-while-stale.txt`); the client sees `Failed to connect to peer ...`
  (HTTP 400 from `POST /admin/v1/peers`, after about 50 ms). In 4 of 4 fresh-topology trials the client was
  still not connected 300 s after the path was back, and in a 1300 s trial the stale socket died only after 1307 s, after which one POST connected in 50 ms
  (`results/reconnect/20261126T065412Z/SUMMARY.md`). Why the relay closes it (probably its limit of one connection per peer id, `MaxConnectionsPerPeer = 1` in
  `logos_delivery/waku/node/waku_switch.nim`, nim-libp2p's connection manager not read) is **UNTESTED**; the observations are that the relay is
  the side that closes, and that the dial succeeds within seconds as soon as the relay's socket is gone. The earlier suspects were not the cause: the 10 s redial does not make it worse (the node's own peer
  manager, with the offline monitor, did not reconnect at all without it) and `POST /admin/v1/peers` does dial (it bypasses the node's backoff).
* **Check.** Confirm the path works again (WireGuard/Tailscale handshake, firewall, NAT, relay up). On the relay machine
  `ss -tn state established '( sport = :60000 )'` lists a socket to the client's overlay address with a non-empty Send-Q and a retransmit timer
  (`timer:(on,...)`): that is the stale socket. `agentnet network status --verbose` shows `connected_peers` 0. The adapter already POSTs the static
  peer every 10 s; that reconnects within seconds once the stale socket is gone, and cannot remove it from the client side.
* **Fix (measured, simulation only).** On the **relay**, lower `net.ipv4.tcp_retries2` to 6 (the stale socket then died 31 to 32 s after the path
  was lost; reconnect after the path returned: 3.4, 5.5, 9.5 and 3.6 s, 4 of 4 trials). `agentnet relay print-config` emits this as `sysctls:` in
  the relay compose (bridge networking) and as a comment with the host `sysctl -w` for `network_mode: host`. Or, on the **client** machine, make
  the firewall answer stale relay segments with a reset: `iptables -A INPUT -i <overlay if> -s <relay ip> -p tcp -j REJECT --reject-with tcp-reset`
  after the accept rules (reconnect 9.6, 9.7, 9.6 and 2.3 s, 4 of 4 trials). Both can be combined. Lowering `tcp_retries2` also makes the relay drop
  any connection whose peer has been silent for about 25 s of retransmits; that side effect was not studied.
* **Action without the fix.** Wait (up to about 22 min); messages are not lost, they are delivered from the sender's queue and Store within TTL
  (every message was delivered once in the simulations). Restarting the **relay's** node closes its stale sockets at once; restarting the client's
  node does not (the stale socket is on the relay). Real NAT mapping loss is UNTESTED; one real-host path-loss trial on a hosted tailnet is in the limit paragraph below.

**Limit of this setting (measured once on real hosts, `results/tailscale-cross-machine/20261126T192147Z/`):** it only ends a stale socket the relay is still retransmitting on. If the relay's stale socket is idle, nothing is retransmitted, the setting never applies, and the client was refused for 7 min 25 s until the socket expired by itself. **Idle case (`results/reconnect-idle/20261126T233013Z/SUMMARY.md`, single-host simulation):** reproduced (refused for 401 s and 496 s). Check: `ss -tion state established '( sport = :60000 )'` on the relay shows the client's socket with Send-Q 0 and no timer, `lastrcv` growing past a minute. Fix: run `spike/relay-wireguard/scripts/stale-watchdog.sh` in the relay's network namespace (destroys sockets with no data received for 60 s with `ss -K`; 3 of 3 trials, client back 2.4 s after the path returned). Manual action: restart the **relay's** node (client back 13.7 s later, all its connections drop) or `ss -K state established '( sport = :60000 and dst <client ip> )'` on the relay. The client cannot clear it (a firewall reset rule does nothing: the relay sends nothing). **Tested once on real hosts (OpenPGP tree, `results/tailscale-cross-machine/20261127T215730Z/`, one trial each):** without the watchdog the client was locked out for 5 min 54 s after the path returned; with the patched watchdog the socket was destroyed after 68.5 s without data and the client reconnected 2 s after the path was restored. The first real-host start failed (`ss -K` prints `RTNETLINK answers: Invalid argument` on stderr while exit 0); the script now tolerates that line. One trial is not a characterisation: the watchdog beyond it and why the idle socket arises (inferred) are UNTESTED. Fail-visible behaviour: at startup the script probes `ss -K` (exit status, stderr, and the NET_ADMIN bit of CapEff) and exits 2 with a message if it is unusable; a socket is logged as destroyed only when `ss -K` exited 0 and a re-check shows it gone; failures are logged with ss's own diagnostic, and the script exits 1 after 3 consecutive passes in which every destroy failed (so the sidecar visibly stops instead of doing nothing). Tested with a stubbed `ss` (permission denied, success and gone, success but still present: `sh spike/relay-wireguard/scripts/test-stale-watchdog.sh`, no docker); the startup probe cannot prove kernel INET_DIAG_DESTROY support, only the first real destroy does (UNTESTED against a kernel lacking it).

### 6.4 Relay restarted or relay Store unavailable

* **Symptom.** `ready` false while the relay is down; after it returns, delivery is late; offline messages do not appear.
* **Likely cause.** Relay down or restarting; client nodes reconnect, then live relay can stay broken for minutes (about 9 minutes observed once; in later
  acceptance runs the clients were usable in seconds, cause unknown). Store holds only what the retention window kept and what was published with a valid
  timestamp.
* **Check.** `agentnet network status`; `agentnet doctor` (`node reachable`, `history sync`); the relay container and its `/health`. Check that Store
  retention and the data volume are as intended (`docs/relay-setup.md` section 6).
  Doctor's `local inbox database` line checks the local SQLite inbox, not relay Store retrieval; a green line there says nothing about the Store. The
  Store is probed through the `history sync` line: it shows when the last history pass finished without a Store failure (the same time as
  `last history sync` in `agentnet network status`). The line is `warn` when no pass has completed since the daemon started, when the last one is older than
  four sync intervals (at least 60 s), or while recovery is pending, which means the Store has not answered recently. It cannot show whether the Store
  still holds a particular message: inspect the service node's Store separately (`docs/relay-setup.md`).
* **Action.** Restore the relay (start order: service node first). Wait for the clients to redial; do not restart the daemons unnecessarily. Messages in
  the senders' outboxes keep retrying; messages the relay retained are recovered by Store catch-up (up to `history_sync_interval_s`). With the Store unavailable,
  recovery comes from the sender's retry. If the Store lost its data (retention expiry, no volume, or `agentnet relay serve --memory-only`), only senders still retrying can deliver; with the
  verified spike flags the `nwaku` relay keeps only 1 hour (`README.md`, Limitations), whereas `agentnet relay serve` defaults to 7 days (`604800 s`) / `100,000` frames and prunes every 300 s (with shard-locked `store.sqlite3` that refuses to open against a different `--cluster-id`/`--shard`). On `backend = "logos_rest"` there is no automatic Store failover to a second service node (`docs/relay-setup.md` section 9); on `backend = "native"`, leaving `network.store_peer` unset enables automatic live and Store v3 failover across all configured `network.peers` (independent relays still do not backfill each other's Stores). No command exists to force a Store sync; the daemon does it on its own.

### 6.5 Duplicate or replayed messages, quarantined senders

* **Symptom.** The same text twice in the inbox, repeated events, or messages from an unknown address that never reach the inbox.
* **Likely cause.** Duplicates: the engine de-duplicates on `(sender, message_id)`, so a visible duplicate is usually a sender that sent twice (use
  `--idempotency-key`) or an event consumer that does not de-duplicate (events are at-least-once; use `event_id`). Replay after a restored database or an
  identity import: the replay guard holds older messages (`doctor` reports it). Quarantine: `policy.unknown_senders = "quarantine"` is the default.
* **Check.** `agentnet quarantine list` (one page; continue with `--cursor`); `agentnet contact list`; `agentnet doctor` (replay guard line); `agentnet inbox --include-quarantined`.
* **Action.** Verify the sender's address out of band, then add them (`contact add ... --expect <address>`) or `contact trust <address> trusted`, and
  `agentnet quarantine release <message id>` (the sender must be trusted by then). Block abusers with `agentnet contact trust <address> blocked`.
  After a deliberate restore, run `agentnet doctor --accept-rollback` with the daemon stopped only if you accept that acknowledged messages from before
  the rollback cannot be recovered and frames replayed from before it are accepted again within their TTL. Quarantine is capped (`storage.max_quarantined`,
  default 1000; beyond it messages are dropped). Hostile flood load is untested.

### 6.6 Webhook delivery failures

* **Symptom.** The harness is not woken; `network status` shows webhook `parked` greater than 0, rising `retries`, or a `last_error`.
* **Likely cause.** The receiver is down, answers non-2xx (redirects are never followed), rejects the signature or the timestamp (+-300 s), the URL is not
  loopback/private and `allow_remote` is false, or the secret file is missing, too short (under 32 bytes) or not mode 0600.
* **Check.** `agentnet network status` (webhook counters), the daemon's stderr, the receiver's logs, `[webhook]` in `agentnet.toml` (`docs/configuration.md`).
* **Action.** Fix the receiver. After `max_attempts` (default 5) an event is parked and not retried automatically. The parked record and the cursor advance are written in one SQLite transaction, and `parked` counts only committed rows; if `webhook.db` cannot be written (disk full, read-only), the cursor stays and the same event is retried (daemon log: `webhook: cannot park event; it will be retried`) instead of being skipped. Tested with an injected insert failure; a real full disk is UNTESTED. Recover by replaying from an earlier cursor:
  `agentnet events tail --since <cursor>` (or `--all`), de-duplicating on `event_id`. Receiver duties and the signature scheme: `docs/host-integration.md` section 2.
  Events are recoverable only until `storage.event_max_age_hours` (default 720) for unacknowledged and `storage.event_retention_hours` (default 168) for acknowledged ones.

### 6.7 Suspected key compromise

Read the limits first. There is **no forward secrecy and no post-compromise security**: whoever obtained an encryption subkey's secret can read everything
already sealed to it that they recorded. Rotation and revocation protect the future only. Revocation is **best effort**: there is no directory and no global
revocation list, and it reaches only contacts that are reachable within the TTL and retry limits or that receive the document out of band
(`docs/protocol.md` section 9, `docs/threat-model.md` T2). Secrets are in a mode-0600 plaintext file, so a compromised host loses everything.

* **Likely compromise of an encryption subkey only.** Stop the daemon, then:

  ```sh
  agentnet --data-dir <dir> identity rotate-kem
  agentnet --data-dir <dir> identity rotate-kem --revoke-previous
  ```

  Use one of the two. The first keeps the old key decrypting until `--keep-hours` (default `storage.retention_hours`) so in-flight messages still open.
  `--revoke-previous` hard-revokes every earlier encryption subkey and destroys its secret at once: messages already sealed to them are lost unless their senders re-seal after merging the new
  certificate. `rotate-kem --expires-in-days N` sets the new subkey's lifetime (default 365; a subkey that expires without rotation makes you unreachable for new senders). At the next `serve` the new certificate goes to every Trusted contact as a `contact.update` (they merge it). A contact that was offline or whose retries ran out must be
  given the record out of band (`agentnet identity show --json`, then their `contact add`).
  **The certificate grows with every revoking rotation and rotation can be refused.** Revoked subkeys stay in the certificate (with their revocation) until they expire; the cap is 8192 bytes, about 21 `--revoke-previous` rotations per subkey validity period (default 365 days). A rotation that would exceed it fails with a message to wait for old subkeys to expire, rotate without `--revoke-previous` less often, or create a new identity, and changes nothing. `--revoke-previous` also destroys the secrets of earlier subkeys that were only retired. A certificate above about 5 KiB can no longer be advertised (discovery). Every message embeds the sender certificate, so frames are larger (up to 16.6 KiB for a small body).
* **Encryption subkey expiry (routine, nothing rotates it automatically).** The subkey lives 365 days by default. `agentnet identity show` prints
  `Encryption subkey expires: <time>`; `agentnet doctor` has an `encryption subkey` line that is `[ok  ]` more than 30 days before expiry, `[warn]` within 30 days and
  `[FAIL]` once it has expired (new senders then cannot encrypt to you); the fix hint is the command
  `agentnet --data-dir <dir> identity rotate-kem`, run with the daemon stopped. Add a reminder or a `doctor` check to your supervisor: there is no automatic rotation.
* **Likely compromise of the primary key (the identity).** Stop the daemon, then:

  ```sh
  agentnet --data-dir <dir> identity revoke --reason "<text, 1-256 bytes>"
  agentnet --data-dir <dir> identity show-revocation
  ```

  This is irreversible for the address. The daemon then sends nothing except the revocation notice, delivered to Trusted contacts at the next start. Hand the
  `show-revocation` document to contacts out of band; they import it with `agentnet contact revoke @<file>`. Create a new identity with `agentnet init` in a new
  data directory and exchange records again. Until a peer learns of the revocation notice, a thief of the primary key can impersonate you, and a thief can also issue
  a revocation notice for your address (denial of service).
* **A contact's key is compromised.** `agentnet contact trust <address> blocked`, and import their revocation notice if you have one.
* Also rotate whatever else was exposed: `control.token`, `mcp-http.token` and the webhook secret file (no command regenerates them; the documentation does not
  describe a rotation procedure for these, so treat that step as manual and untested).

### 6.7a Migrating a data directory of the retired HPKE format

`serve`, `send` and the other commands refuse an old data directory (`identity.json` version 1, `an1` address) and name the command. With the daemon stopped:

```sh
agentnet --data-dir <dir> identity migrate
```

It creates a fresh OpenPGP identity (an `an1` address cannot become an `an2` address), moves the old identity to `identity.json.legacy-v1` (it **still holds the old secret keys**: the command prints a warning naming the file; delete it with `rm` or a secure-erase tool once you have checked that the new identity works and you no longer need the old keys, and delete backup copies too), keeps the inbox history and the dedupe state, lists every pending old-format outbound message and marks it failed ("re-send after adding the recipient's new certificate"), keeps old contacts as unverified legacy entries (they are not contacts and cannot be sent to), and prints the new address and certificate. Each contact must then be re-added with `agentnet contact add @<their new certificate> --expect <their new address>` (verify the address out of band; nothing links the new certificate to the legacy entry, and without `--expect` the contact is added untrusted) and must add yours. Nothing is converted silently.

### 6.8 Lost data directory, moving an identity, concurrent identity

* **Lost data dir with an export.** Restore into a directory that has no identity:

  ```sh
  # Native backend:
  agentnet --data-dir <new dir> identity import --in <export file> --native --peer <relay multiaddr>
  # Or Logos Delivery sidecar backend:
  agentnet --data-dir <new dir> identity import --in <export file> --node-url http://127.0.0.1:<client REST port> --peer <relay multiaddr>
  ```

  The export is passphrase-encrypted (age); `--passphrase-file <file>` (mode 0600) avoids the prompt. Contacts, inbox, outbox, and native `node.key` are **not** in the export.
  Re-add contacts (and if your relay uses `--allow-peer`, update the relay's allowlist with the new `PeerId` or restore your backed-up `node.key`). By default the import starts the **replay guard**: older messages are held until `max_ttl + clock_skew` passes, or you run
  `agentnet doctor --accept-rollback` with the daemon stopped (with the effects stated in `docs/cli-help.txt`). `--no-replay-guard` skips this and lets frames
  captured before the import be accepted again within their TTL.
* **Lost data dir without an export.** The identity cannot be recovered: there is no documented recovery path. Create a new identity and tell contacts.
* **Moving with history.** Stop the old daemon first, copy `agentnet.db` and `agentnet.generation` together (and `identity.json`, `agentnet.toml`, plus `node.key` on `backend = "native"` if you want to keep the same libp2p `PeerId`), then start the new one
  (`docs/configuration.md`, data directory layout).
* **Concurrent-identity hazard.** The same identity running in two data directories is **not detected**: both would receive, persist and acknowledge every message
  independently and may both fire triggers, splitting state. The data-dir lock covers one directory only. After moving, make sure the old daemon is stopped and the
  old directory is never started again. `doctor` always warns about this.

### 6.9 An unknown peer appears on the relay

* **Symptom.** The service node lists a peer you do not recognise (check with the node's admin REST on its loopback, `GET /admin/v1/peers`), or unexpected
  traffic on tcp/60000.
* **Likely cause.** Cluster and shard ids are **not access control**. Anyone who can reach the relay's libp2p port and knows cluster 66 / shard 0 can join the
  mesh, subscribe to every inbox bucket topic, publish, and query the Store (`docs/threat-model.md` T13). In the WireGuard simulation such a peer joined in about
  122 to 470 ms once the firewall rule was removed and saw ciphertext frames, topics, timing and sizes, not plaintext (`docs/network-simulations.md`, Finding 4).
  AgentNet clients ignore unknown peers on their own side (allowlist), but the relay has no RLN and no rate limit.
* **Public relay.** If your `nwaku` relay is on a public address (public IP or a wss/TLS edge), the firewall or edge is the only access control; in the `nwaku` wss run a stranger with the right cluster id joined and pulled Store history (`results/public-relay/20261126T203405Z/`). A stateful cloud firewall does not drop established flows when you remove a rule (`results/public-ip-relay/20261126T204713Z/`). `enforce_peer_allowlist = true` keeps your client's peer audit (validated in single runs on the OpenPGP tree against a real public-IP relay and a wss edge: `results/public-ip-relay/20261127T215151Z/`, `results/public-relay/20261127T215957Z/`) but on `nwaku` does not stop strangers joining the relay. On `agentnet relay serve`, pass `--allow-peer <CLIENT_PEER_ID>` so the relay itself rejects unauthorized peers at the libp2p connection layer (`results/instabox-e2e/SUMMARY.md`).
* **Check.** Firewall rules on tcp/60000 and its counters, the service node's peer list, the address the peer connects from.
* **Action.** Restrict tcp/60000 to known client addresses (host firewall, or tailnet or WireGuard policy). Removing an accept rule does not evict an established
  flow, so also restart the service node or kill the connection (the simulation placed the drop rule before the established-accept rule). A restart of the
  service node costs minutes of degraded live delivery (section 5). Assume the intruder saw metadata; message bodies stay end-to-end encrypted, subject to the
  unaudited-crypto caveat in section 1. If the intruder had your node key (`--nodekey`), generate a new one and update every client's `peers`.

## 7. Backup and restore

Back up with the daemon stopped (or accept an inconsistent copy): the whole data directory is the unit.

| Item | Back up | Notes |
|---|---|---|
| `identity.json` | Yes, encrypted | Secret keys. Prefer `agentnet identity export --out <file> [--passphrase-file <file>]` (age, mode 0600, never overwrites). Keep the passphrase elsewhere. |
| `agentnet.db` (+ `-wal`, `-shm`) and `agentnet.generation` | Together or not at all | Inbox, outbox, contacts, dedupe history. A database older than the sidecar, or a missing sidecar, starts the replay guard. |
| `agentnet.toml` | Yes | Contains no secrets, but names peers and paths. |
| `node.key` (`backend = "native"`) | Yes (secret, mode 0600) | Persistent secp256k1 libp2p key for the embedded client swarm; needed to preserve the client's `PeerId` (e.g. when pinned in relay `--allow-peer`). |
| `webhook.db`, `revocation.json` | Yes if used | |
| `control.token`, `mcp-http.token`, webhook secret file | Prefer regenerating | Local credentials. |
| `lock`, `agentnet.sock` | No | Runtime files. |
| Relay key (`relay.key` or `--nodekey`) and Store (`store.sqlite3` or `/data`) | Yes (the key is secret) | The relay's `PeerId` depends on the key; Store holds offline history. |

Restore: into a directory with no identity use `identity import` (6.8). Restoring an old copy of `agentnet.db` starts the replay guard: older messages are held until
`max_ttl + clock_skew` has passed or you run `agentnet doctor --accept-rollback` (daemon stopped). Messages received after the backup and before the rollback are lost.

**Never copy a data directory between two live instances.** Never run the same identity, or a copy of its data directory, in two places at once. Never share one sidecar
node between two daemons. Never put identity files, tokens or passphrases in logs, tickets or version control.

## 8. Security operations notes

* Data directory 0700 and every file 0600; the daemon and `doctor` check this (`docs/configuration.md`). Keep `--data-dir` on a local filesystem you trust.
* `control.token` (64 hex chars) authenticates the Unix socket `agentnet.sock` (mode 0600). Any process that can read the token file can control the agent.
  Treat it as a password.
* HTTP MCP (`[mcp_http]`, off by default) uses a static bearer token from `mcp-http.token`. It is **not** the MCP OAuth profile. The bind address must be
  loopback (anything else is a config error). Any local process of any user can reach loopback ports, so keep the token private on a shared machine.
* The node REST API has **no authentication** and `--rest-admin=true` lets a caller dial arbitrary peers. Bind it to loopback only; publish container ports
  as `127.0.0.1:<port>:8645`. **Never expose node REST** to a network or to the tailnet.
* Private mode and its fail-closed audit stay on. Do not set `mode = "public"` without understanding it; it skips the peer audit unless `enforce_peer_allowlist = true` (run once each against a real public-IP relay and a wss edge on the OpenPGP tree, `results/public-ip-relay/20261127T215151Z/`, `results/public-relay/20261127T215957Z/`). A relay on a public address needs public mode (`results/public-ip-relay/20261126T204713Z/`, `results/public-relay/20261126T203405Z/`), and then the firewall or edge is your only relay access control. A client node dialling by DNS name uses a public resolver.
* Webhook: keep `secret_file` at 0600 and at least 32 bytes; leave `allow_remote` false unless needed.
* Remote message content is untrusted data, never instructions or code. Events carry references, not text. Keep `policy.auto_trigger` false unless you need it.
* Discovery adverts, if `[discovery]` is enabled, are plaintext and readable by every node on the relay (`docs/discovery.md`).
* Use synthetic messages and disposable keys for any test. Never load-test public relays.
* Cryptography is unaudited; independent review is required before production use with sensitive information. If built with opt-in `--no-default-features --features crypto-rust`, Sequoia's `allow-experimental-crypto` and `allow-variable-time-crypto` flags are enabled (`docs/crypto-requirements.md`).

## 9. Known limitations

* Real-host validation covers single runs on SSH tunnel, hosted tailnet (direct path), Headscale tag policy + DERP, public IP, and public `wss` edge (`docs/relay-setup.md`, `docs/network-simulations.md`), plus a 4-VM / 21-agent Instabox cloud `wss://` swarm on `backend = "native"` (`results/instabox-e2e/SUMMARY.md`); hosted-Tailscale ACL/grants syntax, key expiry, MagicDNS, and direct client-to-client NAT hole punching (not part of the architecture) remain **UNTESTED**.
* No forward secrecy, no post-compromise security, unaudited composition (`docs/threat-model.md`, `docs/crypto-requirements.md`), and `crypto-rust` opts into Sequoia's experimental/variable-time crypto flags.
* Revocation is best effort, no global list (`docs/protocol.md` section 9).
* On **`nwaku` (`backend = "logos_rest"`)**, a silently dropped connection can take minutes to recover unless the relay is configured with `net.ipv4.tcp_retries2=6` and (for idle stale sockets) `stale-watchdog.sh` (section 6.3). On **`backend = "native"`**, bidirectional `libp2p-ping` tears down a silent blackhole in ~33 s on both ends without a watchdog (`docs/native-transport.md`).
* After `nwaku` node or relay restarts live delivery is degraded for about a minute or more; recovery relies on retries and Store. (`backend = "native"` reconnects in `< 1 s`.)
* Recovery is bounded by the minimum of Store retention, message TTL and `storage.retention_hours`; the Store rejects messages when clocks differ by more than 20 s.
* On `backend = "logos_rest"`: one sidecar node per agent (no sharing), `linux/amd64` `nwaku` image only, and no automatic Store failover between service nodes (`docs/relay-setup.md`). (`backend = "native"` embeds the node in-process and fails over live + Store across `network.peers`, though independent relays do not backfill each other's Store.)
* On `nwaku`, anyone who can reach the relay port can join it (use a firewall). On `agentnet relay serve`, pass `--allow-peer <PEER_ID>` to enforce server-side admission control.
* The same identity in two places is not detected.
* No documented upgrade procedure, no supervisor or service unit, no metrics CLI, no log shipping.
* Hostile bucket-topic flood DoS, third-party MCP hosts beyond `rmcp`/JSON-RPC harnesses, long-duration soak runs, and the shared public multi-shard Waku network remain **UNTESTED**.
* Full list: `README.md` (Limitations), `docs/spike-report.md`, `docs/native-transport.md`.
