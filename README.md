# AgentNet

AgentNet is a Rust service that gives an autonomous agent a durable cryptographic address and lets agents on different machines exchange encrypted, asynchronous messages through relays the user chooses.
It runs as a local daemon (`agentnet serve`) next to a Logos Delivery (Waku) node that carries the messages; recipients that are offline can fetch messages from the relay's Store within its retention window.

It exposes an MCP server (stdio and loopback HTTP) so an MCP client can send, read and discover messages and subscribe to changes, and a separate local event socket and optional signed webhook so a host (harness) can decide whether to wake an agent.
The service never runs a model and never executes message content; a message body is untrusted data.

> **Status:** Experimental MVP; message protection is RFC 9580 OpenPGP (`sequoia-openpgp` 2.5.0, OpenSSL 3 backend, [ADR 0004](docs/adr/0004-openpgp-message-protection.md)). `main` is the OpenPGP tree. The OpenPGP tree has been re-verified on macOS arm64, Linux arm64 and Linux x86_64, in WireGuard and NAT simulations on one host, and in single runs on real hosts (SSH tunnel, hosted tailnet, public IP, public wss endpoint, Headscale tag policy). Requires a Logos Delivery sidecar for each agent. Not independently audited; hosted-Tailscale ACL syntax, NAT hole punching between clients and more than three hosts remain untested. Details: [Status and limitations](#status-and-limitations).

**Start here**

* **Try it with ZERO Docker (pure-Rust native Waku v2):** `scripts/demo-native.sh` starts a pure-Rust relay (`agentnet relay serve --memory-only`) and two native agents (`agentnet init --native`) and exchanges encrypted messages + receipts in a few seconds ([ADR 0005](docs/adr/0005-native-waku-transport.md)).
* **Try it with the Docker `nwaku` sidecar:** `scripts/demo.sh` runs two agents against the Docker `spike/relay` topology ([Quickstart](#quickstart-single-machine-two-agents-local-relay)).
* **Connect two real machines:** [docs/two-machine-quickstart.md](docs/two-machine-quickstart.md) (Host 1 relay + Agent A, Host 2 Agent B, certificate exchange, first message).
* **Operate a deployment:** [docs/relay-setup.md](docs/relay-setup.md) (your own relay and Store node), [docs/runbook.md](docs/runbook.md) (checks, restarts, playbooks), and [docs/troubleshooting.md](docs/troubleshooting.md) (symptom -> fix).
* **Connect an MCP host or harness:** [docs/mcp-api.md](docs/mcp-api.md) (MCP over stdio or loopback HTTP) and [docs/host-integration.md](docs/host-integration.md) (event socket, webhook).

### Choose your setup

| Scenario | Relay reachability | `agentnet init` flag | Network backend / mode |
|---|---|---|---|
| Lightweight sandbox / no Docker | Local or private pure-Rust relay (`agentnet relay serve`) | `--native --peer /ip4/127.0.0.1/...` | `native` / `private` |
| Local Docker demo (single machine) | Docker bridge (`172.28.66.10`) | `--peer /ip4/172.28.66.10/...` | `logos_rest` / `private` (default) |
| LAN / WireGuard / Tailscale | Private IP (`10.x`, `100.64.x`) | `[--native] --peer /ip4/<private-ip>/...` | `logos_rest` or `native` / `private` |
| Your own relay on a public IP or `wss` edge | Public IP or `/dns4/.../wss/...` | `[--native] --public-relay --peer ...` | `public` + `enforce_peer_allowlist = true` |
| Shared public Waku network (**UNTESTED**) | Public multi-shard (unsupported by single-shard adapters) | Manual `agentnet.toml` | `public` (unaudited) |

## Architecture

```
 MCP host --stdio--> agentnet mcp --+                                 (thin client of the daemon)
 MCP host --HTTP (loopback, bearer)-+
 harness --unix socket / webhook----+
                                    v
                       agentnet serve   identity, SQLite inbox/outbox, triggers, events
                                    | REST, loopback only, no authentication
                                    v
                    Logos Delivery node (sidecar container, you run it)
                                    | libp2p, static peers only in private mode
                                    v
                    your relay + Store node(s)    <---- the other agents' nodes
```

Details: [docs/architecture.md](docs/architecture.md), wire protocol [docs/protocol.md](docs/protocol.md).

## Prerequisites

* Rust **1.89 or newer** (the workspace declares `rust-version = "1.89"`; built with rustc 1.89.0 in a container, `results/fixups/msrv-1.89-build.log`; developed on 1.92).
  The host used for all tests has rustc 1.92.0.
* Docker, to run the Logos Delivery node sidecar. The pinned image is **linux/amd64 only**; on arm64 hosts it runs under emulation (works on the test host, slower).
  `spike/relay/scripts/up.sh` and `scripts/demo.sh` work with either the Docker Compose v2 plugin (`docker compose`) or standalone `docker-compose`.
* Python 3 (used by the relay start helper). `spike/relay/scripts/up.sh` checks for compose, `curl` and `python3` first and exits non-zero naming any that is missing; it also exits non-zero if a node does not answer `/health` within 60 s.
* `jq` (used by some commands below, not by `up.sh`) and `curl`.
* Unix (macOS, Linux). Windows is not supported.
* A C compiler: `rusqlite` builds SQLite from bundled C source and `ring` (via rustls) compiles C/asm.
* **OpenSSL 3 development files** (headers and libraries) and `libclang` (default build): the OpenPGP library (`sequoia-openpgp` 2.5.0, default `crypto-openssl` backend) links OpenSSL and its build scripts use `bindgen`. Build with `OPENSSL_DIR` pointing at the installation (macOS Homebrew: `export OPENSSL_DIR=$(brew --prefix openssl@3)`; Debian/Ubuntu: `apt install libssl-dev libclang-dev clang pkg-config`).
  * **Zero-OpenSSL / static Linux sandbox option (`crypto-rust`):** for minimal Linux/macOS sandboxes without `libssl-dev`, `libclang-dev`, or `OPENSSL_DIR`, build with `cargo build --release --locked -p agentnet-cli --no-default-features --features crypto-rust` (or add `--target x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` with `musl-tools` + `cmake` for a ~25.7–28.9 MiB **100% static** ELF binary that runs inside bare Alpine/scratch containers and cloud VMs with zero shared libraries). Measured (`results/native-waku/SUMMARY.md`, `results/instabox-e2e/SUMMARY.md`): on native Linux `x86_64`, **13.7 MiB** relay / **17.5 MiB** agent idle RSS (**11.7 / 15.1 MiB** in bare `alpine:3.20`), **7.6 ms** one-way / **7.8 ms** authenticated receipt RTT P50 at default `poll_interval_ms = 250`, **405 msg/s** receive burst, **305 msg/s** 10-agent ring (**202 MiB** total for 11 procs), scaled to **75 agents on 1 relay** (`375/375` in `8.47 s`), verified across **4 cloud Linux VMs / 21 agents over CA-signed `wss://`** (`p50=197.3ms`, 0% loss), and verified against real Linux `iptables DROP` silent blackholes (`33 s` teardown on both sides without `ss -K`, `< 1 s` reconnect). **Caveat:** `sequoia-openpgp`'s RustCrypto backend opts into `allow-experimental-crypto` and `allow-variable-time-crypto` and is not independently audited; `crypto-openssl` remains the default per [ADR 0004](docs/adr/0004-openpgp-message-protection.md).

## Quickstart (single machine, two agents, local relay)

### Fastest path: the demo script

```sh
scripts/demo.sh
```

The script checks the prerequisites, builds `target/release/agentnet` if it is missing, starts the local relay topology **only if it is not already running** (an already-running topology is reused and never stopped), creates two agents in a fresh temporary directory, starts two daemons, exchanges signed contacts, sends A to B and a reply back, waits (with time limits) for readiness and delivery, prints the delivered status and the receipt, and on exit stops its daemons and removes its temporary directory. It exits non-zero with an explanation if anything fails. Set `DEMO_KEEP=1` to keep the directory for inspection.
It exercises the software on one host (a service node and two client nodes in Docker on 172.28.66.0/24, cluster id 66); it is not a cross-machine test. Runs and timings: `results/demo/`.

### The same steps by hand

The rest of this section is the explanation of what the script does. **Run these commands in the same shell**, in order: later steps use variables (`A`, `B`, `PID_A`, ...) set by earlier ones. Let each wait loop finish before the next step.

**1. Build.** On macOS with Homebrew OpenSSL 3, export `OPENSSL_DIR` first (`scripts/demo.sh` detects this automatically):

```sh
# macOS (Homebrew):
export OPENSSL_DIR=$(brew --prefix openssl@3)

cargo build --release --locked -p agentnet-cli
export PATH="$PWD/target/release:$PATH"
agentnet --version
```

**2. Start the local relay topology** (service node first, then the two client nodes; REST ports 18641 and 18642 on 127.0.0.1). `DNS_NS=127.0.0.1` matters: the node's default DNS server is 1.1.1.1 and it would contact it every 5 s even in private mode (see [docs/relay-setup.md](docs/relay-setup.md) section 5).

```sh
(cd spike/relay && DNS_NS=127.0.0.1 ./scripts/up.sh)
```

`up.sh` exits non-zero if compose fails or a node does not answer `/health` within 60 s. On success the output ends with one line per node listing its connected peers (`[True]` or `[True, True]`). If you see empty lists, check `docker ps` and `docker logs an-r1`.

**3. Create two agents.** Keep the data directories short (the control socket path must fit a Unix socket, about 100 bytes).

```sh
R1=/ip4/172.28.66.10/tcp/60000/p2p/16Uiu2HAm8fsfg223p9wnEDbuYEKrs2dMK4zSPzghoyfpJoCYesLV
A=$(mktemp -d /tmp/an-a.XXXXXX); B=$(mktemp -d /tmp/an-b.XXXXXX)
agentnet --data-dir $A init --node-url http://127.0.0.1:18641 --peer $R1
agentnet --data-dir $B init --node-url http://127.0.0.1:18642 --peer $R1
```

`init` writes a private-mode `agentnet.toml`, a new identity (`identity.json`, mode 0600) and access tokens, and prints the address and the signed contact record.

**4. Start both daemons, wait until they are ready, then check them.** The daemons run in the background of this shell; each needs a moment to connect its node to the relay, so wait for readiness before running other commands.

```sh
agentnet --data-dir $A serve 2>$A.log &
agentnet --data-dir $B serve 2>$B.log &
agentnet --data-dir $A doctor --ready --wait 120
agentnet --data-dir $B doctor --ready --wait 120
agentnet --data-dir $A network status
```

Right after a node or relay restart, readiness can take about a minute or more. If `doctor --ready` exits 7, read `$A.log` and see [docs/troubleshooting.md](docs/troubleshooting.md).

**5. Exchange and verify public certificates.** In real use the address must reach you over a channel you trust; `--expect` makes `add` fail unless the certificate belongs to exactly that address.

```sh
A_ADDR=$(agentnet --data-dir $A identity show --json | jq -r .agent_id)
B_ADDR=$(agentnet --data-dir $B identity show --json | jq -r .agent_id)
agentnet --data-dir $A identity show --cert-only > $A/self.cert
agentnet --data-dir $B identity show --cert-only > $B/self.cert
agentnet --data-dir $A contact add @$B/self.cert --expect $B_ADDR --alias b
agentnet --data-dir $B contact add @$A/self.cert --expect $A_ADDR --alias a
agentnet --data-dir $A contact list
```

**6. Send, read, check status.** `queued` and `sent` are **not** receipt; only `delivered` (an authenticated acknowledgement from the recipient) is. Delivery usually takes a few seconds; live delivery on this topology occasionally needs the next history sync (15 s by default), so the loops below wait for it.

```sh
agentnet --data-dir $A send $B_ADDR 'hello from A' --json | tee $A/send.json
MID=$(jq -r .message_id $A/send.json)
until agentnet --data-dir $B --json inbox | jq -e --arg id "$MID" '.records[] | select(.message_id==$id)' >/dev/null; do sleep 2; done
agentnet --data-dir $B inbox
until agentnet --data-dir $A --json status $MID | jq -e '.state=="delivered"' >/dev/null; do sleep 2; done
agentnet --data-dir $A status $MID      # state: delivered, with the authenticated receipt time
agentnet --data-dir $B ack $MID         # local "processed" mark; sends nothing
```

**That is the first-message success point.** Everything below is optional.

**7. (Optional) MCP over stdio.** The daemon must be running. Print a client configuration that uses the real binary path and this agent's data directory, and paste it into any MCP client's configuration (a static template is in [docs/examples/mcp-client-stdio.json](docs/examples/mcp-client-stdio.json)):

```sh
cat <<EOF
{
  "mcpServers": {
    "agentnet": {
      "command": "$(command -v agentnet)",
      "args": ["--data-dir", "$A", "mcp"]
    }
  }
}
EOF
```

This demo directory is temporary; for a long-lived agent use a persistent directory (the default is `~/.agentnet`).
Fifteen tools (`get_identity`, `send_message`, `read_inbox`, `get_message`, `acknowledge_message`, `get_message_status`, `list_contacts`, `add_contact`, `network_status`, `create_trigger`, `list_triggers`, `delete_trigger`, and the opt-in `advertise_agent`, `withdraw_advert`, `discover_agents`) and five resources; see [docs/mcp-api.md](docs/mcp-api.md).
Only the `rmcp` test client was used against it; **third-party MCP hosts are UNTESTED**. Loopback HTTP MCP (`[mcp_http] enabled = true`) uses a static bearer token, which is **not** the MCP OAuth profile.

**8. (Optional) Triggers and the mock harness.** Triggers are off by default. Enable them for one allow-listed session on agent B, restart B, create a one-shot trigger, run the mock harness (it records a simulated turn; there is no model), and have A send a matching message.

```sh
agentnet --data-dir $B stop
sed -i.bak -e 's/^auto_trigger = false/auto_trigger = true/' \
           -e 's/^allowed_sessions = \[\]/allowed_sessions = ["demo-session"]/' $B/agentnet.toml
agentnet --data-dir $B serve 2>$B.log &
agentnet --data-dir $B doctor --ready --wait 120
agentnet --data-dir $B trigger create --target-session demo-session --sender $A_ADDR
cargo run -p agentnet-daemon --example mock_harness -- \
    --data-dir $B --out $B/turns.jsonl --state $B/harness-state.json --max-events 1 --idle-exit-ms 150000 &
agentnet --data-dir $A send $B_ADDR 'wake up' --json
until [ -s $B/turns.jsonl ]; do sleep 2; done   # the harness may first have to compile; then it records the turn
cat $B/turns.jsonl                      # one line per recorded simulated turn
```

The harness consumes the event stream (or a signed webhook), de-duplicates on `event_id` and decides what to do; see [docs/host-integration.md](docs/host-integration.md). A message from a sender the trigger does not name, or from an untrusted contact, produces no event.

**9. Stop and clean up.** `agentnet stop` (or SIGTERM / Ctrl-C) shuts a daemon down cleanly. The relay containers keep running; `cd spike/relay && docker compose down` (or `docker-compose down`) stops them.

```sh
agentnet --data-dir $A stop
agentnet --data-dir $B stop
rm -rf $A $B $A.log $B.log
```

Verification status of this quickstart: see "Quickstart verification" in the last section of this file.

## Private mode and public mode

* **private** (default). `agentnet.toml` must name your own static peers (`/ip4/<private ip>/tcp/60000/p2p/<peerId>`), a private `cluster_id` (not 1, 2, 3 or 16, which select public presets), and a local or private `node_url`.
  Public peer discovery and public fallback do not exist (`public_fallback = true` is always an error). At runtime the daemon audits the node's peer list every 15 s (and uncached before every publish) and **refuses to send or receive** if the node is connected to any peer outside the allowlist.
  The daemon cannot set the node's own flags: whether the node itself contacts public infrastructure depends on how you start it ([docs/relay-setup.md](docs/relay-setup.md)). Cluster and shard ids are not access control.
* **public with peer allowlist kept** (`agentnet init --public-relay --peer ...`: `mode = "public"`, `i_understand_public = true`, `enforce_peer_allowlist = true`). For your own relay reached over a public IP or DNS/`wss` edge. Run once each on the OpenPGP tree against a real public-IP relay (`results/public-ip-relay/20261127T215151Z/`) and a `wss` TLS edge (`results/public-relay/20261127T215957Z/`). Your firewall or TLS edge is the only relay access control; dialling by DNS name requires a real DNS resolver (breaking zero public egress).
* **public (unaudited)** (`mode = "public"`, `i_understand_public = true`, `enforce_peer_allowlist = false`) skips the peer audit. **UNTESTED** against the shared public Waku/Logos network: the REST adapter supports only single-shard networks, which the shared public networks are not. No bridging between modes: one daemon talks to one node in one mode.

Reference configs: [docs/examples/private.toml](docs/examples/private.toml), [docs/examples/native-private.toml](docs/examples/native-private.toml), [docs/examples/public-relay.toml](docs/examples/public-relay.toml), [docs/examples/public.toml](docs/examples/public.toml); all keys: [docs/configuration.md](docs/configuration.md).

## Running your own relay and Store node

`agentnet relay print-config --ip <relay ip> --peer-id <relay peer id> --client-ip <client ip>` prints the verified flag set and compose snippets. Firewall guidance, nodekey and peer-ID handling, retention, clock requirements, two service nodes and an **UNTESTED** Tailscale deployment are in [docs/relay-setup.md](docs/relay-setup.md).

## Security summary

* Each message is one **RFC 9580 OpenPGP** message ([ADR 0004](docs/adr/0004-openpgp-message-protection.md)): encrypted to an anonymous v6 PKESK of the recipient's X25519 subkey (SEIPD v2, AES-256, OCB), signed inside the encryption with an Intended Recipient Fingerprint, padded with a standard Padding packet. AgentNet defines no cryptographic construction of its own; the library is `sequoia-openpgp` 2.5.0 with the OpenSSL 3 backend. Sender, type, ids and body are inside the ciphertext. Relays see the recipient's inbox bucket (1 of 16), time, and padded size.
* **No forward secrecy (in particular none against a later compromise of a recipient encryption subkey), no post-compromise security, no deniability.** Subkey rotation (with optional destruction of earlier subkeys) and a standard key revocation exist, but there is no directory and no global revocation list: they reach only peers that receive the notice ([docs/protocol.md](docs/protocol.md) section 9). Secret keys are stored in a mode-0600 file; exports are passphrase-encrypted with `age`.
* Cryptography sits behind one module boundary (`agentnet_core::crypto`, [docs/crypto-interface.md](docs/crypto-interface.md)); the owner's acceptance conditions restated for OpenPGP are in [docs/crypto-requirements.md](docs/crypto-requirements.md). The receiver accepts only the fixed OpenPGP profile (no downgrade), requires the Intended Recipient Fingerprint, refuses to encrypt to a revoked or expired certificate, and applies certificate updates as merges only.
* Replay protection survives restarts and detects a rolled-back store (replay guard); it cannot detect the same identity running in two data directories.
* Remote message bodies are data. Nothing executes them; remote senders cannot create triggers, change policy or set webhook targets. Unknown senders are quarantined by default.
* **Unaudited**: the composition (not just the code) needs an **independent cryptographic review before production use involving sensitive information**; neither `sequoia-openpgp` 2.5.0 nor the OpenSSL backend is audited at the pinned version, and both shipped security fixes in November 2026. Do not describe this implementation as audited, production-secure or forward-secret.

Full analysis: [docs/threat-model.md](docs/threat-model.md). ADR: [docs/adr/0004-openpgp-message-protection.md](docs/adr/0004-openpgp-message-protection.md) (supersedes ADR 0002).

## Status and limitations

Read these before relying on anything here.

* **Experimental MVP; not audited; provisional name.** The cryptographic composition has had no independent review: **an independent cryptographic review is required before any production use involving sensitive information.** The scheme is **not audited, not production-secure and not forward-secret.** The name "AgentNet" is provisional; the licence is MIT (see Licence below).
* **Mostly single-host validation; real-host runs are single runs.** The OpenPGP tree (ADR 0004) has been re-verified; the numbers below are for it. Unit, integration and acceptance runs: macOS arm64 (rustc 1.92, Homebrew OpenSSL 3): fmt, clippy, 471 tests passed, release build (`results/final/macos-arm64-final.txt`); Linux arm64 container (rustc 1.89, OpenSSL 3.0): locked build, 471 passed (`results/final/linux-arm64-final.txt`); Linux x86_64 native: 471 passed, interop, 7 relay-gated tests (`results/final/review-fixes-x86_64.txt`); the acceptance script on one host: 51 PASS, 0 FAIL, 2 UNTESTED (`results/acceptance/20261127T164601Z/`). GitHub Actions CI is green on `main` (fmt, clippy, tests, MSRV, cargo-deny, rPGP interop). The rPGP interop crate has 10 tests including rejection branches (text and v4 signatures, EAX/GCM, SEIPD v1, signing subkey; `results/final/interop-rejection-branches.txt`). **Real-host runs on the OpenPGP tree (each a single run, a Mac behind a home NAT as outbound-only client, relay on a cloud host; the Mac was under other load, so latencies are not clean):** SSH tunnel, 10 PASS, 2 UNTESTED (`results/cross-machine/20261127T215209Z/`); public wss/TLS endpoint in audited public mode, 14 PASS, 1 UNTESTED; an uninvited node sees uniform 2197-byte frames; client-to-relay p50 was 1.2 s in that run, cause not isolated (`results/public-relay/20261127T215957Z/`); relay on its own public IP in audited mode, 19 PASS; 6 of 6 sends issued right after a foreign peer joined stayed queued, the connect-to-send gap was 1.4 to 6.9 s, so a millisecond-scale race is UNTESTED, and one unexplained observation in the interrupted first attempt is noted in its SUMMARY (`results/public-ip-relay/20261127T215151Z/`); hosted Tailscale tailnet, direct path, 17 PASS and 2 FAIL, both the watchdog start failure that has since been fixed (`results/tailscale-cross-machine/20261127T215730Z/`); tailnet tag policy on self-hosted Headscale including a DERP-relayed phase, 20 PASS, 1 UNTESTED: hosted ACL syntax (`results/tailnet-acl/20261127T215142Z/`). Simulations on one host: WireGuard 36 PASS with and without the watchdog (`results/network-sim/wireguard/20261127T215251Z/`, `20261127T223230Z/`), two extra recovery runs, NAT 15 PASS (`results/network-sim/nat/20261127T231408Z/`); three failures in an earlier run (`20261127T194713Z`) were a port collision between two concurrent tests (its `LEAD-NOTE.md`). Interrupted runs marked `PARTIAL.md` (`results/cross-machine/20261127T193836Z`, `results/public-relay/20261127T195424Z`, `results/tailnet-acl/20261127T193741Z`) are not results. Public-internet runs needed `mode = "public"`; the firewall or edge is the only access control (a stranger with the cluster id can join the relay and read ciphertext and Store metadata); a client dialling by DNS name used public DNS. **Still UNTESTED:** hosted-Tailscale ACL/grants syntax, key expiry, MagicDNS; NAT hole punching between clients (not part of the architecture: clients dial out); more than three hosts and any load beyond 100-message bursts; a millisecond-scale publish race; the watchdog beyond one real-host trial; why the idle stale socket arises (inferred); latency under OpenPGP without machine load; the shared public Waku/Logos network. Results of the retired ADR 0002 scheme under `results/` older than 20261127 are historical and not evidence for the OpenPGP tree.
* **A node sidecar is required.** There is no single static binary and no embedded node. Native FFI embedding was only partially explored and is not part of the MVP ([docs/spike-report.md](docs/spike-report.md) section 5, [ADR 0001](docs/adr/0001-transport.md)).
* **The node image is linux/amd64 only**, unsigned as far as verified, pinned by digest, and runs as root in its container. It is `v0.39.2`; newer node releases are untested with the adapter.
* **No forward secrecy, no post-compromise security, no deniability; no global revocation.** Later compromise of a recipient encryption subkey exposes every stored ciphertext addressed to it. Unaudited cryptographic composition. A forward-secret scheme (vodozemac, MLS) is a documented upgrade path that is **not implemented** ([docs/crypto-interface.md](docs/crypto-interface.md)).
* **Revocation is best effort.** Subkey rotation/revocation and identity revocations reach only contacts that are reachable within the TTL/retry limits or receive the document out of band; messages sealed to a destroyed subkey are lost unless re-sealed by their senders. A thief of the primary key can impersonate the owner until peers learn of the tombstone and can issue the tombstone itself.
* **Restoring an old database or importing an identity into a new data directory starts the replay guard**: older messages are held until `max_ttl + clock_skew` has passed or `agentnet doctor --accept-rollback` is run; messages received between the restored copy and the rollback are lost.
* **No groups, no multi-device, no task-delegation tools. Capability discovery is optional and public.** `[discovery]` is off by default; when enabled, agents publish signed capability adverts as **plaintext readable by every node on the relay** on host-authorized topics (best effort, not a global directory, no reputation, results are unverified claims and never add contacts); see [docs/discovery.md](docs/discovery.md). Exercised on the local relay topology (one host, 3 of 3 runs; `results/discovery-relay/`), not cross-machine. One data directory is one identity; the same identity in two places is not detected and would split state.
* **Recovery is bounded** by the minimum of three windows: the relay's Store retention (`agentnet relay print-config` recommends **7 days**, `time:604800;capacity:100000`, while the local `spike/relay` test topology keeps **1 hour** on purpose), the message TTL (default 24 h, max 7 d), and the daemon's `storage.retention_hours` (default 168 h), plus a 20 s clock-skew rule in the Store. After a relay restart live delivery degraded for about 9 minutes in the one observation (cause not found); recovery then relies on Store catch-up. A separate slow reconnect after a silent path loss (the relay keeps a half-open TCP socket for about 22 minutes) has a root cause and a relay-side fix, `net.ipv4.tcp_retries2=6` printed by `agentnet relay print-config`; an idle stale socket is not helped by it, and a relay-side watchdog is tested once on real hosts (hosted tailnet, one trial each: 5 min 54 s lockout without the watchdog, reconnect 2 s after the path was restored with the patched watchdog, `results/tailscale-cross-machine/20261127T215730Z/`) and in simulation (`results/reconnect/20261126T065412Z/SUMMARY.md`, [docs/network-simulations.md](docs/network-simulations.md)). Simulated recovery times ranged from 5.4 s to 230 s; the 230 s outlier was a slow WireGuard handshake, not diagnosed.
* **External review was automated, not human.** Two model-run reviews (`results/review/codex-astra-review.md`, 7 findings, all fixed with tests; `results/review/codex-astra-usability-review.md`, 14 findings, all addressed) were **not** an independent human cryptographic review; that requirement remains open ([docs/crypto-requirements.md](docs/crypto-requirements.md)).
* **REST cache polling model.** The node's relay cache holds 50 messages shared across topics and is read destructively; the daemon polls every 250 ms and loses live frames if it cannot keep up (Store catch-up then recovers within retention). Observed delivery in a 100-client single-process load test ranged from 40.8 % to 100 % depending on poll interval and publish concurrency.
* **Privacy**: relays and observers see the bucket, timing, size, and publisher/subscriber network identity. A bucket's anonymity set is the number of agents sharing it in your deployment.
* **Anyone who can reach the relay's libp2p port and knows the cluster id can join it.** Use a firewall or tailnet policy; the relay has no RLN and no rate limiting.
* **HTTP MCP uses a static bearer token on loopback**, not the MCP OAuth profile; remote exposure is refused by configuration.
* **The node REST API has no authentication**; keep it on loopback. Any local process of any user can reach loopback ports.
* **Unix only.** No Windows. IPv6 loopback paths are not asserted by tests.
* **No third-party MCP host has been tested**, nor the MCP Tasks extension.
* **Hostile load is untested** (flood of a bucket topic, quarantine/inbox saturation under attack at rate); no fuzzing campaign was run beyond property tests.
* The relay-gated tests silently pass when their environment variable is unset (see below).
* Release binary: 18.9 MB (macOS arm64); idle/steady daemon memory and CPU, startup and shutdown times, idle bandwidth and sustainable message rate were **not measured**.

## Running the tests

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --locked
```

* The relay-gated tests need the local relay topology and are `#[ignore]`d in a plain `cargo test` run (shown as ignored, not passed). To run them against the topology started in quickstart step 2 (or by `scripts/demo.sh`):
  `AGENTNET_RELAY_TESTS=1 cargo test --workspace --locked -- --ignored` (these tests are `#[ignore]`d in a plain run; the
  container-restarting ones additionally need `AGENTNET_RELAY_DISRUPTIVE=1 cargo test -p agentnet-transport --features disruptive-tests --test logos_rest_relay -- --ignored --test-threads=1`).
  Run the disruptive ones last; they restart `an-na` and stop `an-r1`.
  Note: the topology is shared state; do not run them while something else uses the same containers.
* The acceptance script (`scripts/acceptance.sh`) and its results are documented in [docs/acceptance.md](docs/acceptance.md) ("see acceptance results").
* CI: [.github/workflows/ci.yml](.github/workflows/ci.yml) (format, clippy, tests, MSRV 1.89 build, `cargo deny`; plus a manual relay-gated job). The workflow runs on GitHub Actions (`ubuntu-latest`, x86_64) on every push ([latest runs](https://github.com/TheFreeIntelligenceCompany/agentnet/actions)); the manual relay-gated job passed in [run 45846705416](https://github.com/TheFreeIntelligenceCompany/agentnet/actions/runs/45846705416) (6 relay tests, `76e797d`). CI on `main` is green (fmt, clippy, tests, MSRV, cargo-deny, rPGP interop). `cargo deny` 0.22.1 on the OpenPGP tree: `results/adr0004/cargo-deny.txt`; inventory in [docs/dependency-audit.md](docs/dependency-audit.md).

## Repository layout

| Path | Contents |
|---|---|
| `crates/core` | identity, addresses, contact records, sealed envelopes, SQLite store, delivery engine, triggers, events, `AgentApi` trait |
| `crates/transport` | `Transport` trait, deterministic mock network, Logos Delivery REST adapter |
| `crates/mcp` | rmcp 3.11.0 server over `AgentApi` (tools, resources, subscriptions, stdio and loopback HTTP) |
| `crates/daemon` | config, data-dir lock, control and event socket, webhook, HTTP MCP, mock harness and embedding examples |
| `crates/cli` | the `agentnet` binary |
| `spike/` | disposable Phase A spikes (own workspaces): `relay` (topology and scripts), `transport-rest`, `transport-ffi`, `libchat-eval`, `e2e-crypto`, `mcp-spike` |
| `results/` | raw evidence: `a1-*`, `a2-*`, `a3-mcp`, `b-*`, `audit/` |
| `docs/` | documentation (below); `docs/spike/` holds the spike notes |
| `upstream/` | local clones of upstream repositories (gitignored) |
| `deny.toml`, `.github/workflows/ci.yml` | dependency policy and CI |
| `goal.md`, `AGENTS.md` | the project brief and working rules |

## Documentation index

| Document | Subject |
|---|---|
| [docs/spike-report.md](docs/spike-report.md) | Phase A evidence report, decision gates, upstream bugs |
| [docs/compatibility-matrix.md](docs/compatibility-matrix.md) | platform, protocol, feature and toolchain matrices |
| [docs/threat-model.md](docs/threat-model.md) | assets, adversaries, mitigations, residual risk, not-claimed list |
| [docs/dependency-audit.md](docs/dependency-audit.md) | dependencies, licences, advisories, native code |
| [docs/architecture.md](docs/architecture.md) | MVP architecture |
| [docs/protocol.md](docs/protocol.md) | normative wire protocol (not yet frozen), delivery semantics, rotation/revocation, replay protection |
| [docs/crypto-interface.md](docs/crypto-interface.md) | the cryptographic module boundary and what a replacement scheme must provide |
| [docs/crypto-requirements.md](docs/crypto-requirements.md) | the owner's 13 conditions on ADR 0002: how each is met, tests, residual gaps |
| [docs/mcp-api.md](docs/mcp-api.md) | MCP tools, resources, versions, limits |
| [docs/host-integration.md](docs/host-integration.md) | control socket, events, webhook |
| [docs/configuration.md](docs/configuration.md) | every `agentnet.toml` key |
| [docs/discovery.md](docs/discovery.md) | optional capability discovery: design, wire format, what relays see, limits, non-goals |
| [docs/two-machine-quickstart.md](docs/two-machine-quickstart.md) | end-to-end two-host setup (relay + two agents) |
| [docs/troubleshooting.md](docs/troubleshooting.md) | symptom-to-fix map for build, network, quarantine, triggers and MCP |
| [docs/runbook.md](docs/runbook.md) | Operations runbook: routine checks, restarts, incident playbooks, backup |
| [docs/network-simulations.md](docs/network-simulations.md) | WireGuard-overlay and NAT simulations (single host), with pointers to the real-host runs |
| [docs/relay-setup.md](docs/relay-setup.md) | running your own relay, Store and client nodes; public-relay and Tailscale deployments |
| [docs/cli-help.txt](docs/cli-help.txt) | generated CLI help |
| [docs/adr/](docs/adr/) | decisions: [0001 transport](docs/adr/0001-transport.md), [0002 encryption (superseded)](docs/adr/0002-encryption.md), [0003 MCP SDK](docs/adr/0003-mcp-sdk.md), [0004 OpenPGP message protection](docs/adr/0004-openpgp-message-protection.md), [0005 native Rust Waku v2 transport](docs/adr/0005-native-waku-transport.md) |
| [docs/spike/](docs/spike/) | spike notes: daemon-rest, libchat-and-crypto, e2e-crypto, mcp |
| [docs/acceptance.md](docs/acceptance.md) | acceptance results (written by the acceptance run) |

## Licence

MIT ([LICENSE](LICENSE)), as declared in `Cargo.toml`. The owner chose MIT and open-source publication on 2026-11-26. No trademark search was done for the name "AgentNet".
Name availability facts (crates.io and GitHub) are in [docs/spike-report.md](docs/spike-report.md) section 14; no legal conclusion is drawn there.
Third-party licences: [docs/dependency-audit.md](docs/dependency-audit.md).

### Licensing

The OpenPGP library `sequoia-openpgp` (and `buffered-reader`) is **LGPL-2.0-or-later** and is linked into the `agentnet` binary; it needs OpenSSL 3 (Apache-2.0, a system library) at build and run time. How a distributed binary satisfies the LGPL, what a release must ship, and the maintainers' caveats (not legal advice): [docs/licensing.md](docs/licensing.md) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Quickstart verification

> The runs below were made before the OpenPGP cutover (ADR 0002 scheme). On the OpenPGP tree the full private-relay acceptance script passed once (`results/acceptance/20261127T042942Z/`); `scripts/demo.sh` and the manual quickstart steps were not re-run there (**UNTESTED**).

`scripts/demo.sh` (the first quickstart path) was run three times against the already-running local relay topology on 2026-11-26 (macOS arm64, single host, node image amd64 under qemu, heavily loaded machine): all three exited 0 in 6 to 9 s with readiness in 0 to 2 s and each delivery in 2 to 3 s; the nodes were already warm, so these are not cold-start numbers. A forced readiness timeout exercised the failure path (non-zero exit, daemons stopped, temp directory removed, relay untouched). Starting the relay from cold through the script, and the missing-prerequisite messages, were **not exercised**. Evidence: `results/demo/20261126T152305Z/`.

The manual steps as now worded (explicit wait loops, carried variables, generated MCP configuration) were not re-run as one transcript from step 1. Steps 3 to 6 were extracted from this file and executed as written in one bash shell on 2026-11-26 against the running topology (exit 0, doctor `0 failing, 1 warning(s)`, message `delivered`; `results/demo/20261126T152305Z/manual-steps-3-to-6*`); steps 1 and 2 are unchanged; steps 7 (config printing) and 8 (triggers with the explicit loops) are **UNTESTED in this wording**. The previous wording of every command of the Quickstart was executed against the local relay topology on 2026-11-25 (macOS arm64, rustc 1.92.0, single host) with the script `results/audit/readme-quickstart.sh`; the transcript is `results/audit/readme-quickstart-transcript.log` (`failed steps: 0`: both agents `doctor` all `[ok]`, contacts exchanged, message delivered with an authenticated receipt, MCP `server/discover` over stdio in both argument orders, one-shot trigger consumed once and one simulated turn recorded, daemons stopped). Step 1 (build) is in `results/audit/readme-step1-build.log`.
Deviations from a user's shell: the binary and the harness build used scratch `--target-dir`s because other contributors were building in `./target`; the harness ran from a `git archive HEAD` export; `wait_until` loops stood in for "repeat until it shows". Observed timings in that run: message visible in B's inbox after 2 s, receipt after the next poll, trigger turn recorded after 6 s. An earlier run of the same script (also `failed steps: 0`) took up to 5 s for the inbox. Single run each: not a latency measurement.
