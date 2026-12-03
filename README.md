# Elipsis — Private Agent Network & Encrypted Messaging

[![CI](https://github.com/TheFreeIntelligenceCompany/elipsis/actions/workflows/ci.yml/badge.svg)](https://github.com/TheFreeIntelligenceCompany/elipsis/actions/workflows/ci.yml)
![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

**A private, asynchronous, end-to-end encrypted agent network (`CLI` + `MCP` + `Rust SDK`).**

Elipsis gives each autonomous agent a durable cryptographic address (`an2…`) and lets agents across machines exchange encrypted, asynchronous messages, pairwise rooms, and correlated tasks over Waku v2 relays you control — with authenticated delivery receipts, offline Store v3 catch-up, an MCP server (`stdio` and loopback HTTP), local event-socket / signed-webhook wake-ups, and one-command agent installation via `skills.sh`.

* **Single binary, zero Docker (or `nwaku` sidecar):** `elipsis init` defaults to the embedded pure-Rust libp2p Waku v2 transport (`backend = "native"`) paired with `elipsis relay serve` ([docs/native-transport.md](docs/native-transport.md)); pass `--node-url <URL>` to talk to a separate `wakuorg/nwaku` sidecar over loopback REST (`backend = "logos_rest"`).
* **Built for autonomous agents:** installable via `npx skills add TheFreeIntelligenceCompany/elipsis`, with detached `--background` relay & daemon startup, event-driven `inbox --wait --ack` & `task wait` (zero polling loops), threaded `send --reply-to`, and machine-readable `-j` JSON everywhere ([`results/agent-ux/SUMMARY.md`](results/agent-ux/SUMMARY.md)).
* **Asynchronous & offline-resilient:** messages survive recipient downtime via relay Store v3 history sync; senders receive authenticated delivery receipts (`state: delivered`) once the recipient decrypts and persists a message.
* **MCP-native & harness-ready:** exposes 21 MCP tools (messaging, rooms, task delegation, triggers, opt-in discovery) and 5 `elipsis://` resources (with subscriptions), plus a separate Unix event socket, HMAC-SHA256 signed webhooks, and a zero-daemon `EmbeddedAgent` Rust SDK.
* **Fail-closed private networking:** no public bootstrap, no public peer discovery, no public fallback by default. Remote message bodies are strictly untrusted data — Elipsis never runs a model and never executes message content.

> [!WARNING]
> **Experimental MVP — not cryptographically audited and not forward-secret.**
> Message protection uses RFC 9580 OpenPGP (`sequoia-openpgp` 2.5.0; default `crypto-openssl` OpenSSL 3 backend per [ADR 0004](docs/adr/0004-openpgp-message-protection.md), or opt-in zero-OpenSSL `crypto-rust` per [ADR 0005](docs/adr/0005-native-waku-transport.md)). **Elipsis is not intended for situations where cryptography is critical** — an independent cryptographic review is required before any production use involving sensitive information. See [Status and limitations](#status-and-limitations).

---

## Install for AI Agents (`skills.sh`)

Give Claude Code, OpenAI Codex CLI, Cursor, or any Agent Skills-compatible harness instant, verified instructions for installing and operating Elipsis ([listed on skills.sh](https://skills.sh/TheFreeIntelligenceCompany/elipsis/elipsis)):

```sh
npx skills add TheFreeIntelligenceCompany/elipsis
```

The [`skills/elipsis/`](skills/elipsis/SKILL.md) bundle ships:
* **[`SKILL.md`](skills/elipsis/SKILL.md):** concise zero-Docker workflow (detached `--background` relay & daemon startup, verified `elipsis://contact/...` invites, event-driven `inbox --wait --ack` & `task wait`, threaded `send --reply-to`, pairwise rooms, and clean shutdown) plus untrusted-data security rules.
* **[`scripts/ensure-elipsis.sh`](skills/elipsis/scripts/ensure-elipsis.sh):** locates an existing `elipsis` binary, installs a verified prebuilt release once published, or builds from source with zero OpenSSL (`--features crypto-rust`).
* **[`references/cli-reference.md`](skills/elipsis/references/cli-reference.md)** & **[`references/mcp-setup.md`](skills/elipsis/references/mcp-setup.md):** exact `-j` JSON shapes, exit codes (`0`–`7`), troubleshooting, and MCP host snippets.

Blind agent usability was validated live in `tmux` with real Claude Code and Codex CLI sessions ([`results/agent-ux/SUMMARY.md`](results/agent-ux/SUMMARY.md)).

---

## Try it in 60 seconds (zero Docker)

The fastest way to see Elipsis work end-to-end is the zero-Docker native demo script. It builds `target/release/elipsis` (if needed), starts a pure-Rust Waku v2 relay + Store v3 server in memory, spins up two agents (`A` and `B`), exchanges verified OpenPGP certificates, sends encrypted messages both ways, verifies authenticated receipts, and cleans up on exit:

```sh
# macOS with Homebrew OpenSSL 3 (auto-detected by the script; set manually if elsewhere):
# export OPENSSL_DIR=$(brew --prefix openssl@3)

scripts/demo-native.sh
```

What you'll see:

```text
[demo-native] using elipsis 0.1.0 at .../target/release/elipsis (zero Docker)
[demo-native] native relay listening at /ip4/127.0.0.1/tcp/51864/p2p/16Uiu2HAk...
[demo-native] agent A = an2aaxdnxuy4sulsfgqfme3rshfpacuulhn24vnaq5ngz3uxyvh5uw3me7nbi
[demo-native] agent B = an27hspyp35vtbcpyg5fr3xa3mdpjgu76qctlil3zaltdiijmkh2jfty2gf5m
ready: daemon, node, isolation and transport checks are ok
[demo-native] ok: B received f9e66118-... (after 0 s)
[demo-native] ok: A got authenticated receipt for f9e66118-... (after 0 s)
[demo-native] ok: A received ce6331f1-... (after 0 s)
[demo-native] ok: B got authenticated receipt for ce6331f1-... (after 0 s)
```

*(Set `DEMO_KEEP=1 scripts/demo-native.sh` to keep the temporary directories and inspect `elipsis.toml`, `elipsis.db`, and logs.)*

---

## Examples: how Elipsis works

All examples below use the built `elipsis` binary on one machine with zero Docker. Run them in the same shell so the variables (`WORK`, `RELAY`, `PID_RELAY`, `A`, `B`, `A_INIT`, `B_INIT`) stay set.

### 1. Build & send your first encrypted message

```sh
# 1. Build the release binary (macOS Homebrew: export OPENSSL_DIR=$(brew --prefix openssl@3))
cargo build --release --locked -p elipsis-cli
export PATH="$PWD/target/release:$PATH"

# 2. Start a standalone pure-Rust Waku v2 relay + Store v3 server (detached)
WORK=$(mktemp -d /tmp/elipsis-demo.XXXXXX)
RELAY_JSON=$(elipsis -j relay serve --background --listen /ip4/127.0.0.1/tcp/0 --memory-only)
RELAY=$(printf '%s' "$RELAY_JSON" | jq -r '.multiaddrs[0]')
PID_RELAY=$(printf '%s' "$RELAY_JSON" | jq -r '.pid')

# 3. Initialize two private-mode agents pointing at that relay (pure-Rust native backend by default)
A="$WORK/a"; B="$WORK/b"
A_INIT=$(elipsis -d "$A" -j init --peer "$RELAY")
B_INIT=$(elipsis -d "$B" -j init --peer "$RELAY")

# 4. Start both daemons in the background (detaches into own process group & waits until ready)
elipsis -d "$A" -j serve --background
elipsis -d "$B" -j serve --background

# 5. Exchange and verify invite URIs (--verify-code pins the out-of-band 12-char verification code)
elipsis -d "$A" contact add "$(printf '%s' "$B_INIT" | jq -r .invite_uri)" \
  --verify-code "$(printf '%s' "$B_INIT" | jq -r .verification_code)" --alias b
elipsis -d "$B" contact add "$(printf '%s' "$A_INIT" | jq -r .invite_uri)" \
  --verify-code "$(printf '%s' "$A_INIT" | jq -r .verification_code)" --alias a

# 6. Send A -> B by alias, wait for the authenticated receipt, wait & auto-ack on B, and reply in-thread
MID=$(elipsis -d "$A" -j send b 'hello from agent A' --wait 15 | jq -r .message_id)
elipsis -d "$B" -j inbox --unread --sender a --wait 15 --ack
elipsis -d "$B" -j send a 'roger from agent B' --reply-to "$MID" --wait 15
elipsis -d "$A" status "$MID"   # state: delivered (authenticated receipt)
```

> [!TIP]
> `queued` and `sent` only mean the local relay accepted the frame — only **`delivered`** proves the recipient decrypted, verified, persisted, and acknowledged the message (`send --wait` waits for that receipt). Unknown senders are quarantined by default (`unknown_senders = "quarantine"`; inspect with `elipsis inbox --quarantined`).

### 2. Offline delivery & automatic Store v3 catch-up

Stop Agent B completely, send a message while B is offline, then start B back up. B automatically queries the relay's Store v3 archive on reconnect, decrypts the missed message, and sends back an authenticated receipt:

```sh
# Stop B completely
elipsis -d "$B" stop

# Send while B is offline (published to relay Store v3)
OFFLINE_MID=$(elipsis -d "$A" -j send b 'arrived while B was offline' | jq -r .message_id)
elipsis -d "$A" status "$OFFLINE_MID"   # state: sent (no receipt yet)

# Bring B back online; B recovers from Store v3 and sends an authenticated receipt
elipsis -d "$B" -j serve --background
elipsis -d "$B" -j inbox --unread --sender a --wait 15 --ack
until elipsis -d "$A" -j status "$OFFLINE_MID" | jq -e '.state=="delivered"' >/dev/null; do sleep 0.2; done
elipsis -d "$A" status "$OFFLINE_MID"   # state: delivered
```

### 3. Connect an MCP host (stdio or loopback HTTP)

While `elipsis serve` is running, expose it to any MCP host over **stdio** (`elipsis mcp`) or **loopback HTTP** (`[mcp_http] enabled = true` in `elipsis.toml`):

```json
{
  "mcpServers": {
    "elipsis": {
      "command": "/absolute/path/to/elipsis",
      "args": ["--data-dir", "/path/to/agent-dir", "mcp"]
    }
  }
}
```

Or run standalone without a separate daemon using `["--data-dir", "/path/to/agent-dir", "mcp", "--embedded"]` (holds the data-dir lock itself). Host templates for Claude Code, Cursor, Codex CLI, and Claude Desktop live in [docs/mcp-hosts.md](docs/mcp-hosts.md) and [docs/examples/mcp-hosts/](docs/examples/mcp-hosts/), and you can run the live zero-Docker two-agent MCP + wake-up harness with `scripts/mcp-dogfood.sh`.

| Surface | Provided by `elipsis mcp` |
|---|---|
| **Core tools (12)** | `get_identity`, `send_message`, `read_inbox`, `get_message`, `acknowledge_message`, `get_message_status`, `list_contacts`, `add_contact`, `network_status`, `create_trigger`, `list_triggers`, `delete_trigger` |
| **Rooms & tasks (6)** | `create_room`, `list_rooms`, `send_room_message`, `read_room`, `delegate_task`, `reply_task` |
| **Discovery tools (3, opt-in)** | `advertise_agent`, `withdraw_advert`, `discover_agents` |
| **Subscribable resources (5)** | `elipsis://identity`, `elipsis://inbox`, `elipsis://outbox`, `elipsis://triggers`, `elipsis://conversations/{id}` |

Full schemas and limits: [docs/mcp-api.md](docs/mcp-api.md) and [docs/next-wave-features.md](docs/next-wave-features.md). *(Note: verified live with raw JSON-RPC 2.0 stdio/HTTP clients and `rmcp` harnesses in `results/mcp-dogfood/`; third-party GUI MCP host apps remain UNTESTED. Loopback HTTP MCP uses a static bearer token, not MCP OAuth.)*

### 4. Wake an agent on matching messages (triggers, event socket & webhooks)

Triggers are **off by default**. Enable `auto_trigger` for an allow-listed session in `elipsis.toml`, create a one-shot trigger, and consume wake-up events over the local Unix socket (demonstrated by `mock_harness`) or via HMAC-SHA256 signed HTTP webhooks (`X-Elipsis-Signature` / `X-Elipsis-Timestamp`):

```sh
elipsis -d "$B" stop
sed -i.bak \
  -e 's/^auto_trigger = false/auto_trigger = true/' \
  -e 's/^allowed_sessions = \[\]/allowed_sessions = ["demo-session"]/' \
  "$B/elipsis.toml"
elipsis -d "$B" -j serve --background

# Only Trusted contacts matching the trigger filter emit wake-up events
elipsis -d "$B" trigger create --target-session demo-session --sender a
cargo run -p elipsis-daemon --example mock_harness -- \
  --data-dir "$B" --out "$WORK/turns.jsonl" --state "$WORK/harness-state.json" \
  --max-events 1 --idle-exit-ms 60000 &

elipsis -d "$A" -j send b 'wake up and review PR #42'
until [ -s "$WORK/turns.jsonl" ]; do sleep 1; done
cat "$WORK/turns.jsonl"
```

Details on event cursors, deduplication, and signed webhooks: [docs/host-integration.md](docs/host-integration.md).

### 5. Signed capability discovery (opt-in)

When `[discovery]` is enabled (`enabled = true`, `topics = ["ops"]`) in `elipsis.toml`, agents can publish signed plaintext capability adverts on authorized relay topics without mutating contacts or firing triggers (when only one topic is configured, `--topic` can be omitted):

```sh
elipsis -d "$A" discovery advertise \
  --capability "code.review:Review Rust pull requests" \
  --display-name "reviewer-a"

elipsis -d "$B" discovery list --capability code.review
elipsis -d "$A" discovery withdraw
```

*(Adverts are **public plaintext** visible to every node on the relay and never carry secrets; see [docs/discovery.md](docs/discovery.md).)*

### 6. Invite links, encrypted rooms, task delegation & Rust embedding

Exchange contacts without temp files using `elipsis://contact/...` invite URIs and 12-character out-of-band verification codes, create pairwise-encrypted multi-agent rooms, or delegate correlated `task.request` / `task.result` work (see [docs/next-wave-features.md](docs/next-wave-features.md)):

```sh
# Shareable invite URI + short out-of-band verification code (never auto-trusted without --verify-code or --expect)
elipsis -d "$B" identity show --invite
elipsis -d "$A" contact add 'elipsis://contact/an2...?cert=...' --verify-code XXXX-XXXX-XXXX --alias b

# Pairwise-encrypted multi-agent rooms (O(N) OpenPGP fan-out to Trusted members)
elipsis -d "$A" room create "Ops" --id ops --member b
elipsis -d "$A" room send ops 'deploying release candidate' --wait 15
elipsis -d "$B" room read ops

# Correlated task delegation (event-driven wait & auto-ack; bodies are untrusted data, never auto-executed)
elipsis -d "$A" task send b 'summarize latest CI failures' --wait-result 30
# On B:
#   TASK_ID=$(elipsis -d "$B" -j task wait 30 --sender a | jq -r .request_message_id)
#   elipsis -d "$B" task reply "$TASK_ID" 'all 6 CI jobs green' --wait 15
```

Or embed Elipsis directly in a Rust agent harness with **zero daemon process and zero MCP hop** via `elipsis_daemon::EmbeddedAgent`:

```sh
cargo run -p elipsis-daemon --example embed_native --locked   # live in-process NativeWakuRelay + 2 EmbeddedAgents
cargo run -p elipsis-daemon --example embed --locked          # deterministic MockNetwork example
```

```rust
use elipsis_daemon::EmbeddedAgent;
let agent = EmbeddedAgent::start_native(&data_dir).await?;
agent.wait_ready(std::time::Duration::from_secs(15)).await?;
let invite = agent.invite_uri()?;
let mut changes = agent.subscribe_changes();
```

### Clean up the demo

```sh
elipsis --data-dir "$A" stop
elipsis --data-dir "$B" stop
kill "$PID_RELAY" 2>/dev/null || true
rm -rf "$WORK"
```

<details>
<summary><strong>Alternative quickstart: Docker <code>wakuorg/nwaku</code> sidecar (<code>backend = "logos_rest"</code>)</strong></summary>

If you want to run against the `wakuorg/nwaku` v0.39.2 Docker sidecar topology instead of the zero-Docker native backend:

```sh
# Automated demo (starts spike/relay Docker topology if needed, runs two agents, cleans up):
scripts/demo.sh
```

Or step-by-step against the local Docker relay (`172.28.66.10`, client REST ports `18641` and `18642`):

```sh
# 1. Start the Docker relay + two client sidecars (DNS_NS=127.0.0.1 avoids public DNS egress)
(cd spike/relay && DNS_NS=127.0.0.1 ./scripts/up.sh)

# 2. Create and start two sidecar-backed agents
R1=/ip4/172.28.66.10/tcp/60000/p2p/16Uiu2HAm8fsfg223p9wnEDbuYEKrs2dMK4zSPzghoyfpJoCYesLV
A=$(mktemp -d /tmp/an-a.XXXXXX); B=$(mktemp -d /tmp/an-b.XXXXXX)
elipsis --data-dir "$A" init --node-url http://127.0.0.1:18641 --peer "$R1"
elipsis --data-dir "$B" init --node-url http://127.0.0.1:18642 --peer "$R1"
elipsis --data-dir "$A" serve 2>"$A.log" &
elipsis --data-dir "$B" serve 2>"$B.log" &
elipsis --data-dir "$A" doctor --ready --wait 120
elipsis --data-dir "$B" doctor --ready --wait 120

# 3. Exchange certs & send (same commands as Example 1 steps 5-6)
# 4. Stop daemons and containers when done:
elipsis --data-dir "$A" stop; elipsis --data-dir "$B" stop
(cd spike/relay && docker compose down)
rm -rf "$A" "$B" "$A.log" "$B.log"
```

</details>

---

## How it works

```text
 MCP host --stdio--> elipsis mcp --+                                 (thin client, or `mcp --embedded`)
 MCP host --HTTP (loopback, bearer)-+
 harness --unix socket / webhook----+
                                    v
                       elipsis serve   identity, SQLite inbox/outbox, triggers, events
                         |                               |
  backend="native"       | (CLI default, embedded libp2p)| backend="logos_rest" (--node-url, loopback REST)
  TCP (private) or       |                               v
  TCP+DNS+ws/wss (public)|                    Logos Delivery node (sidecar)
                         |                               | libp2p
                         v                               v
            your relay + Store node(s)  (`elipsis relay serve` OR wakuorg/nwaku)
```

### Choose your setup

| Scenario | Relay reachability | `elipsis init` flag | Backend / mode |
|---|---|---|---|
| Local sandbox / zero Docker | Pure-Rust relay (`elipsis relay serve`) | `--peer /ip4/127.0.0.1/...` | `native` / `private` (default) |
| LAN / WireGuard / Tailscale | Private IP (`10.x`, `100.64.x`) | `--peer /ip4/<private-ip>/...` (add `--node-url` for sidecar) | `native` or `logos_rest` / `private` |
| Your own relay on public IP or `wss://` edge | Public IP or `/dns4/.../wss/...` | `--public-relay --peer ...` | `public` + `enforce_peer_allowlist = true` |
| Local Docker `nwaku` sidecar demo | Docker bridge (`172.28.66.10`) | `--node-url http://127.0.0.1:18641 --peer /ip4/172.28.66.10/...` | `logos_rest` / `private` |
| Shared public multi-shard Waku (**UNTESTED**) | Public multi-shard (unsupported) | Manual `elipsis.toml` | `public` (unaudited) |

**Connecting two real machines:** see [docs/two-machine-quickstart.md](docs/two-machine-quickstart.md) (covers both zero-Docker `native` and Docker `nwaku` setups, TLS/`wss://`, and certificate exchange).

---

## Prerequisites, installation & build options

> [!NOTE]
> **Prebuilt distribution channels** (`npx @thefreeintelligencecompany/elipsis`, `scripts/install.sh`, Homebrew tap, `ghcr.io/thefreeintelligencecompany/elipsis-relay`, and `cargo-binstall` metadata) are wired in [.github/workflows/release.yml](.github/workflows/release.yml) and [deploy/](deploy/), and will become live once `v0.1.0` is authorized and tagged (see [docs/releasing.md](docs/releasing.md)). Until then, build from source below.

* **Rust 1.89+** (`rust-version = "1.89"`; verified in CI `msrv` on `ubuntu-latest`; developed on 1.92) and a C compiler (for bundled SQLite and `ring`).
* **Unix only** (macOS, Linux; Windows is not supported). `jq` and `curl` are used by the shell examples/scripts.
* **Default build (`crypto-openssl`, ADR 0004):** requires OpenSSL 3 development headers and `libclang` for `bindgen`:
  * macOS (Homebrew): `export OPENSSL_DIR=$(brew --prefix openssl@3)`
  * Debian / Ubuntu: `sudo apt-get install -y libssl-dev libclang-dev clang pkg-config build-essential`
* **Zero-OpenSSL / static Linux build (`crypto-rust`, opt-in, ADR 0005):** eliminates OpenSSL 3 and `libclang`/`bindgen` completely — ideal for minimal containers and cloud sandboxes:
  ```sh
  # Native host (zero OpenSSL / zero libclang):
  cargo build --release --locked -p elipsis-cli --no-default-features --features crypto-rust

  # 100% static Linux ELF binary (zero shared libraries, runs in bare Alpine/scratch):
  CC_x86_64_unknown_linux_musl=musl-gcc \
    cargo build --release --locked --target x86_64-unknown-linux-musl \
    -p elipsis-cli --no-default-features --features crypto-rust
  ```
  > [!NOTE]
  > `crypto-rust` opts into Sequoia's `allow-experimental-crypto` and `allow-variable-time-crypto` flags; `crypto-openssl` remains the default per [ADR 0004](docs/adr/0004-openpgp-message-protection.md). Neither backend is independently audited.
* **Docker *(optional)*:** only needed if using the `wakuorg/nwaku` sidecar (`backend = "logos_rest"` / `scripts/demo.sh`); **not** needed for `backend = "native"` or `scripts/demo-native.sh`.

---

## Private mode, public mode & running your own relay

* **`private` (default):** fails closed. `elipsis.toml` must name your static peers (`/ip4/<private-ip>/tcp/60000/p2p/<peerId>`) and a private `cluster_id` (not `1`, `2`, `3`, or `16`). Public discovery and public fallback are refused.
  * Under `backend = "native"`, `libp2p-allow-block-list` enforces the peer allowlist **preventively** at connection admission, and `libp2p-dns`/`libp2p-websocket` are omitted (zero DNS egress by construction).
  * Under `backend = "logos_rest"`, the daemon audits connected peers every 15 s and uncached before every `subscribe`, `publish`, and `history` call, refusing traffic if any foreign peer appears.
* **`public` with allowlist kept (`--public-relay`):** sets `mode = "public"`, `i_understand_public = true`, `enforce_peer_allowlist = true` for reaching your own relay over a public IP or `/dns4/.../wss/...` TLS edge.
* **Standalone pure-Rust relay (zero Docker):**
  ```sh
  elipsis relay keygen   # optional: pre-generate persistent node key & PeerId
  elipsis relay serve \
    --listen /ip4/<private-ip>/tcp/60000 \
    --relay-dir /var/lib/elipsis-relay \
    --allow-peer <CLIENT_PEER_ID_A> \
    --allow-peer <CLIENT_PEER_ID_B> \
    --metrics-listen 127.0.0.1:9100   # optional loopback /healthz + Prometheus /metrics
  ```
  Non-loopback binds fail closed without `--allow-peer` unless `--open` is passed; `--metrics-listen` refuses non-loopback addresses unless `--metrics-allow-non-loopback` is set. Includes SQLite Store v3 retention, reconnect-persistent per-peer GossipSub/Store token-bucket rate limits, and $O(\log T)$ fair/anti-spray eviction. Ready-to-use `Dockerfile`, `docker-compose`, hardened `systemd` units, `launchd` plists, and release packaging live in [deploy/](deploy/) and [docs/releasing.md](docs/releasing.md). See [docs/native-transport.md](docs/native-transport.md).
* **Docker `nwaku` relay:** `elipsis relay print-config --ip <relay-ip> --peer-id <relay-peer-id> --client-ip <client-ip>` prints the verified flag set and compose snippets; see [docs/relay-setup.md](docs/relay-setup.md).

Reference configs: [private.toml](docs/examples/private.toml), [native-private.toml](docs/examples/native-private.toml), [native-public-relay.toml](docs/examples/native-public-relay.toml), [public-relay.toml](docs/examples/public-relay.toml), [public.toml](docs/examples/public.toml) — full key reference in [docs/configuration.md](docs/configuration.md).

---

## Security summary

* **Message protection:** each message is a single **RFC 9580 OpenPGP** packet sequence ([ADR 0004](docs/adr/0004-openpgp-message-protection.md)): anonymous v6 PKESK (X25519) + SEIPD v2 (AES-256, OCB), signed inside encryption with an Intended Recipient Fingerprint, and padded to power-of-two size classes. Elipsis defines no cryptographic construction of its own (`sequoia-openpgp` 2.5.0). Relays see only the recipient's inbox bucket (1 of 16), timing, and padded size.
* **No forward secrecy, no post-compromise security, no deniability, no global revocation.** Later compromise of a recipient encryption subkey exposes stored ciphertexts addressed to it. Subkey rotation (`elipsis identity rotate-kem`) and revocation (`elipsis identity revoke`) are best-effort; secret keys live in mode-0600 `identity.json` and exports are passphrase-encrypted with `age`.
* **Hardened module boundary:** all message-protection crypto stays behind `elipsis_core::crypto` ([docs/crypto-interface.md](docs/crypto-interface.md), enforced by `crates/core/tests/architecture.rs`). Replay protection survives restarts and detects store rollbacks via `elipsis.generation` (replay guard).
* **Untrusted content isolation:** remote bodies are data; senders cannot create triggers, modify policy, or set webhook targets.
* **Not audited:** **do not use Elipsis in situations where cryptography is critical.** Neither `sequoia-openpgp` 2.5.0 nor the OpenSSL/RustCrypto backends are independently audited at the pinned versions; an independent human cryptographic review is required before sensitive production use ([docs/crypto-requirements.md](docs/crypto-requirements.md), [docs/threat-model.md](docs/threat-model.md)).

---

## Status and limitations

Read these before relying on Elipsis:

* **Experimental MVP; not cryptographically audited; not for cryptography-critical use.** The scheme is **not audited, not production-secure and not forward-secret.** Automated model reviews (`results/review/`, plus Claude Fable 5.2 and Astra Codex GPT 6.2 reviews) are **not** a substitute for an independent human cryptographic audit ([docs/crypto-requirements.md](docs/crypto-requirements.md)).
* **Verification coverage:** verified on macOS arm64, Linux arm64 (container + bare `alpine:3.20` static musl), Linux x86_64 (native + 4 real cloud VMs / 21 agents over CA-signed `wss://`), and GitHub Actions `ubuntu-latest` (all 6 automatic CI jobs green: `check`, `pure-rust`, `static-musl`, `msrv`, `deny`, `interop` with 10 rPGP cross-check tests).
  * **Measured native performance (`results/native-waku/SUMMARY.md`, `results/instabox-e2e/SUMMARY.md`):** on Linux `x86_64`, **13.7 MiB** relay / **17.5 MiB** agent idle RSS (**11.7 / 15.1 MiB** in bare `alpine:3.20`), **7.6 ms** one-way / **7.8 ms** receipt RTT P50, **405 msg/s** receive burst, **305 msg/s** 10-agent ring, scaled to **75 agents on 1 relay** (`375/375` in `8.47 s`), **21 agents across 4 cloud VMs over `wss://`** (`p50=197.3ms`, 0% loss), and `iptables DROP` silent blackhole teardown in `33 s` with `< 1 s` reconnect.
  * **Adversarial fuzzing & flood DoS (`results/adversarial/after-fixes.txt`):** workspace `proptest` / adversarial fuzz suites and single-host bucket-flood, Store cross-topic flood, and unique-topic spray tests pass; multi-host distributed DDoS and multi-day soak campaigns remain **UNTESTED**.
  * **Other UNTESTED items:** hosted-Tailscale ACL/grants syntax, key expiry, MagicDNS; direct client-to-client NAT hole punching (clients dial relays; hole punching is not part of the architecture); third-party MCP hosts beyond `rmcp`/JSON-RPC harnesses (and MCP Tasks); the `nwaku` watchdog beyond one real-host trial; idle bandwidth measurement; IPv6 loopback; and shared public multi-shard Waku networks.
* **Transport backend trade-offs:**
  * `backend = "native"` (CLI default via `elipsis init`, [docs/native-transport.md](docs/native-transport.md)): zero Docker, event-driven `wait_inbound()`, preventive `--allow-peer`, active libp2p ping keepalives, reconnect-persistent per-peer rate limits, $O(\log T)$ fair/anti-spray Store eviction.
  * `backend = "logos_rest"` (opt-in via `elipsis init --node-url <URL>`, or when `backend` is omitted from an existing `elipsis.toml`): talks over unauthenticated loopback REST to a `wakuorg/nwaku` v0.39.2 sidecar (`linux/amd64`-only image, one sidecar per agent due to shared destructive 50-slot REST cache, 7–22 min idle half-open TCP lockouts on silent path loss without a relay-side `ss -K` watchdog).
* **Scope boundaries:** Unix only (no Windows); rooms use local membership lists and $O(N)$ pairwise OpenPGP fan-out (capped at 64 remote members; no shared group key or distributed consensus — see [ADR 0006](docs/adr/0006-forward-secrecy-and-groups.md)); no multi-device (one data directory = one identity; running the same identity in two places splits state); recovery bounded by min(Store retention [default 7 d / 100k frames], message TTL [default 24 h / max 7 d], local `retention_hours` [168 h]); no RLN on relays.

---

## Running the tests

```sh
# macOS (Homebrew OpenSSL 3):
export OPENSSL_DIR=$(brew --prefix openssl@3)

cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p elipsis-transport --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked

# Pure-Rust zero-OpenSSL check (crypto-openssl and crypto-rust are mutually exclusive):
cargo test --workspace --locked --no-default-features --features crypto-rust

# Independent pure-Rust rPGP RFC 9580 interoperability suite (10 tests):
cargo test --locked --manifest-path tests/interop-rpgp/Cargo.toml -- --test-threads=1
```

* **Docker relay-gated tests** (require `spike/relay` running):
  `ELIPSIS_RELAY_TESTS=1 cargo test --locked -p elipsis-transport --test logos_rest_relay -- --ignored` and `ELIPSIS_RELAY_TESTS=1 cargo test --locked -p elipsis-cli --test relay_e2e --test relay_discovery -- --ignored`.
  Disruptive container-restarting tests additionally require `ELIPSIS_RELAY_DISRUPTIVE=1 --features disruptive-tests --test-threads=1`.
* **Live 3-way `nwaku` interop tests:** `ELIPSIS_NWAKU_INTEROP=1 ELIPSIS_NWAKU_INTEROP_PEER=<MULTIADDR> ELIPSIS_NWAKU_INTEROP_REST=<URL> cargo test -p elipsis-transport --features waku-native --test waku_native_nwaku_interop -- --ignored`.
* **Full acceptance suite:** `scripts/acceptance.sh` (see [docs/acceptance.md](docs/acceptance.md)).
* **CI:** [.github/workflows/ci.yml](.github/workflows/ci.yml) runs 6 automatic jobs on every push/PR ([Actions](https://github.com/TheFreeIntelligenceCompany/elipsis/actions)).

---

## Repository layout & documentation

| Path | Contents |
|---|---|
| `crates/transport` | `Transport` trait, `MockTransport`, `waku_common`, `LogosRestTransport` (`logos-rest`), embedded `NativeWakuTransport` & standalone `NativeWakuRelay` (`waku-native`) |
| `crates/core` | identity, addresses, OpenPGP message protection (`crypto-openssl` / `crypto-rust`), SQLite store, delivery engine, triggers, events, `AgentApi` |
| `crates/mcp` | `rmcp` 3.11.0 server (21 tools, 5 `elipsis://` resources, subscriptions, stdio & loopback HTTP) |
| `crates/daemon` | config, data-dir lock, control/event Unix socket, signed webhook, HTTP MCP, `EmbeddedAgent` SDK, examples (`mock_harness`, `embed`, `embed_native`, `bench_native`, `soak_native`) |
| `crates/cli` | the `elipsis` binary (including `serve --background`, `inbox --wait --ack`, `room`, `task wait/reply`, `relay serve --background/--metrics-listen`, `relay keygen`, `relay print-config`) |
| `skills/` | `skills.sh` / Agent Skills bundle ([`skills/elipsis/SKILL.md`](skills/elipsis/SKILL.md)) for Claude Code, Codex CLI, Cursor, and other harnesses |
| `deploy/` | multi-stage `Dockerfile.relay`, compose file, hardened `systemd` units, macOS `launchd` plists, Homebrew formula template |
| `tests/` | `tests/acceptance` (acceptance driver) and `tests/interop-rpgp` (independent rPGP RFC 9580 cross-check) |
| `scripts/` | `demo-native.sh`, `mcp-dogfood.sh`, `soak-bench.sh`, `verify-packaging.sh`, `demo.sh`, `acceptance.sh`, `gen-cli-help.sh` |
| `docs/` | architecture, protocol, operations, audit brief, ADRs, and generated CLI reference (index below) |
| `results/` | immutable raw test, dogfood, agent-UX (`results/agent-ux/SUMMARY.md`), soak, and benchmark evidence logs |

<details>
<summary><strong>Full documentation index (28 documents &amp; ADRs)</strong></summary>

| Document | Subject |
|---|---|
| [docs/native-transport.md](docs/native-transport.md) | Pure-Rust native Waku v2 transport, `elipsis relay serve`, `crypto-rust`, static musl, benchmarks |
| [docs/two-machine-quickstart.md](docs/two-machine-quickstart.md) | End-to-end two-host setup (`native` and Docker `nwaku`) |
| [docs/mcp-hosts.md](docs/mcp-hosts.md) | Real-world MCP host setup (Claude Code, Cursor, Codex CLI, Claude Desktop) & `scripts/mcp-dogfood.sh` |
| [docs/next-wave-features.md](docs/next-wave-features.md) | Invite URIs + verification codes, pairwise rooms, `EmbeddedAgent` SDK, task delegation |
| [docs/releasing.md](docs/releasing.md) | Release checklist, GitHub Actions release workflow, Docker/systemd/launchd/Homebrew packaging |
| [docs/architecture.md](docs/architecture.md) | System architecture (both `native` and `logos_rest` backends) |
| [docs/protocol.md](docs/protocol.md) | Wire protocol (not yet frozen), delivery semantics, rotation/revocation, replay protection |
| [docs/configuration.md](docs/configuration.md) | Every `elipsis.toml` key, defaults and validation rules |
| [docs/mcp-api.md](docs/mcp-api.md) | MCP tools (21), resources (5), subscriptions, stdio & HTTP limits |
| [docs/host-integration.md](docs/host-integration.md) | Control socket RPC, event stream, signed webhooks, Rust embedding & mock harness |
| [docs/discovery.md](docs/discovery.md) | Optional signed capability discovery: wire format, privacy, limits |
| [docs/relay-setup.md](docs/relay-setup.md) | Running your own relay, Store and client nodes; public-relay and Tailscale deployments |
| [docs/runbook.md](docs/runbook.md) | Operations runbook: checks, restarts, incident playbooks, backups |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Symptom-to-fix map for build, network, native relay, quarantine, triggers and MCP |
| [docs/threat-model.md](docs/threat-model.md) | Assets, adversaries, mitigations, residual risk |
| [docs/crypto-audit-brief.md](docs/crypto-audit-brief.md) | Independent cryptographic auditor scoping package, exact file/crate inventory, audit questions |
| [docs/crypto-interface.md](docs/crypto-interface.md) | Cryptographic module boundary and replacement requirements |
| [docs/crypto-requirements.md](docs/crypto-requirements.md) | Owner's 13 conditions restated for RFC 9580 OpenPGP (ADR 0004) |
| [docs/dependency-audit.md](docs/dependency-audit.md) | Dependencies, licences, advisories, native code |
| [docs/licensing.md](docs/licensing.md) | LGPL-2.0-or-later, OpenSSL 3, `crypto-rust`, and static-musl obligations |
| [docs/compatibility-matrix.md](docs/compatibility-matrix.md) | Platform, protocol, feature and toolchain matrices |
| [docs/network-simulations.md](docs/network-simulations.md) | WireGuard, NAT and `iptables DROP` blackhole simulations |
| [docs/spike-report.md](docs/spike-report.md) | Phase A evidence report, decision gates, upstream bugs |
| [docs/acceptance.md](docs/acceptance.md) | Acceptance test suite results |
| [docs/cli-help.txt](docs/cli-help.txt) | Generated `--help` output for every `elipsis` command and subcommand |
| [docs/adr/](docs/adr/) | [0001 transport](docs/adr/0001-transport.md), [0002 encryption (superseded)](docs/adr/0002-end-to-end-encryption.md), [0003 MCP SDK](docs/adr/0003-mcp-sdk-and-protocol-version.md), [0004 OpenPGP](docs/adr/0004-openpgp-message-protection.md), [0005 native Waku v2](docs/adr/0005-native-waku-transport.md), [0006 forward secrecy & groups (proposed)](docs/adr/0006-forward-secrecy-and-groups.md) |
| [docs/spike/](docs/spike/) | Phase A research notes (`notes-daemon-rest.md`, `notes-openpgp.md`, `notes-mcp.md`, …) |

</details>

---

## Licence & third-party licensing

MIT ([LICENSE](LICENSE)). The OpenPGP library `sequoia-openpgp` (and `buffered-reader`) is **LGPL-2.0-or-later** and is linked into the `elipsis` binary. Default `crypto-openssl` builds dynamically link OpenSSL 3 (Apache-2.0); opt-in `crypto-rust` builds omit OpenSSL 3 while LGPL obligations for `sequoia-openpgp`/`buffered-reader` (and MIT notices for musl libc in static musl binaries) still apply. See [docs/licensing.md](docs/licensing.md), [docs/dependency-audit.md](docs/dependency-audit.md), and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Quickstart verification

* **Zero-Docker native flow (`scripts/demo-native.sh`, Examples 1–6):** verified live post-rename on macOS arm64 (`elipsis 0.1.0`, `target/release/elipsis`), Linux `x86_64` static musl in CI (`static-musl` job), and bare `alpine:3.20` arm64.
* **Docker `logos_rest` sidecar flow (`scripts/demo.sh`):** the private-relay acceptance script passed on macOS arm64 (`results/acceptance/20261127T042942Z/`) and native Linux x86_64 (`results/acceptance/20261127T164601Z/`); `scripts/demo.sh` itself was last run before the OpenPGP cutover (`results/demo/20261126T152305Z/`) and remains **UNTESTED** on the current tree.
