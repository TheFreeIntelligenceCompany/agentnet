# Two-Machine Quickstart

This guide connects **Agent A on Host 1** (which also runs your private relay + Store node) and **Agent B on Host 2** (behind NAT or on a private LAN/VPN, dialling out to Host 1).

> **Prerequisite:** Both hosts have `elipsis` built (see `README.md` Prerequisites; on macOS with default `crypto-openssl` set `export OPENSSL_DIR=$(brew --prefix openssl@3)`, or build with `--no-default-features --features crypto-rust` for zero OpenSSL).
>
> **Choose your transport backend:**
> - **Option A — Zero-Docker Native Rust Waku v2 (recommended for fast setup):** Single `elipsis` binary on both hosts (`elipsis relay serve` + `elipsis init --native`). No Docker, no sidecars, `< 1 s` mesh readiness, and server-side `--allow-peer` admission control. See [docs/native-transport.md](native-transport.md).
> - **Option B — Docker Logos Delivery (`nwaku`) Sidecar:** Uses `wakuorg/nwaku` v0.39.2 containers (`backend = "logos_rest"`). Requires Docker with `docker compose` (or `docker-compose`).
>
> **Which network mode to pick:**
> - **LAN / WireGuard / Tailscale (private IP, e.g. `10.x.x.x` or `100.x.y.z`):** default private mode (`elipsis init --peer ...`).
> - **Public IP or WSS/TLS domain name:** audited public mode (`elipsis init --public-relay --peer ...`). On `elipsis relay serve`, also restrict clients with `--allow-peer <CLIENT_PEER_ID>` (or firewall TCP port `60000` on Host 1).

---

## Option A — Zero-Docker Native Rust Waku v2 (`backend = "native"`)

### Step A1 — Start the native Rust relay + Store on Host 1

Generate a persistent relay key (optional — `relay serve` auto-creates `<relay-dir>/relay.key` on first start) and launch the relay:

```sh
# On Host 1 (private LAN / WireGuard / Tailscale IP, e.g. 10.0.0.5)
export RELAY_IP=<HOST1_IP>

# First time: start with --open on a firewalled private LAN, OR pass --allow-peer <PEER_ID>
# (see Step A2 to obtain each client's PeerId via `elipsis init --native`).
elipsis relay serve \
  --listen "/ip4/${RELAY_IP}/tcp/60000" \
  --relay-dir ~/.elipsis-relay \
  --open 2>~/.elipsis-relay.log &
```

> **Fail-closed admission:** For any non-loopback `--listen` address, `elipsis relay serve` refuses to start unless you pass one or more `--allow-peer <CLIENT_PEER_ID>` flags (recommended for internet-facing relays) or explicitly pass `--open`. For `wss://` behind a TLS reverse proxy (Caddy/nginx/Traefik), listen on `--listen /ip4/127.0.0.1/tcp/8000/ws`, terminate TLS on port 443, and have clients dial `/dns4/<host>/tcp/443/wss/p2p/<RELAY_PEER_ID>` with `--public-relay`.

Wait 1 second and copy the printed multiaddr from `~/.elipsis-relay.log` (or compute the PeerId ahead of time with `elipsis relay keygen`):

```
RELAY_PEER=/ip4/<HOST1_IP>/tcp/60000/p2p/16Uiu2HAm...
```

### Step A2 — Initialize and start both native Elipsis daemons

No sidecar container is needed — each `elipsis serve` embeds its own isolated libp2p Waku v2 node (`<data-dir>/node.key` holds its persistent secp256k1 `PeerId`).

```sh
# On Host 1 (Agent A) AND separately on Host 2 (Agent B):
# Private IP relay:
elipsis --data-dir ~/.elipsis init --native --peer "$RELAY_PEER"
# (If RELAY_PEER is a public IP or wss hostname, also pass `--public-relay`.)

elipsis --data-dir ~/.elipsis serve 2>~/.elipsis.log &
elipsis --data-dir ~/.elipsis doctor --ready --wait 30
```

`doctor --ready --wait 30` typically passes within 1–2 seconds on `backend = "native"`. Now jump to **Step 4 — Exchange and verify public certificates** below.

---

## Option B — Docker Logos Delivery (`nwaku`) Sidecar (`backend = "logos_rest"`)

### Step 1 — Start the relay + Store node on Host 1

Generate a persistent node key for the relay, print the verified Docker Compose config, and start it:

```sh
# On Host 1
export RELAY_IP=<HOST1_IP>                # e.g. 10.0.0.5 (LAN/VPN) or your public IPv4
export RELAY_NODEKEY=$(openssl rand -hex 32)
```

Generate the compose file (use `elipsis relay print-config` to inspect all flags):

```sh
# On Host 1
elipsis relay print-config --ip "$RELAY_IP" --peer-id PLACEHOLDER --client-ip "$RELAY_IP"
```

Save the `## docker-compose: relay / store node` block to `relay-compose.yml`, start it, and read the relay's deterministic peer ID:

```sh
# On Host 1
RELAY_NODEKEY="$RELAY_NODEKEY" docker compose -f relay-compose.yml up -d
sleep 3
curl -s http://127.0.0.1:18640/info | jq -r '.listenAddresses[0]'
```

Record the printed multiaddr, e.g.:
```
RELAY_PEER=/ip4/<HOST1_IP>/tcp/60000/p2p/16Uiu2HAm...
```

> **Firewall check on Host 1:** Allow TCP `60000` **only** from Host 2's IP. Keep REST port `18640` bound to `127.0.0.1` only.

### Step 2 — Start a client sidecar node on each host

Remember the hard rule for `logos_rest`: **one Logos Delivery client node per agent**.

On **Host 1** (for Agent A) and **Host 2** (for Agent B), save the `## docker-compose: client node` block from `elipsis relay print-config --ip "$RELAY_IP" --peer-id "<RELAY_PEER_ID>" --client-ip "<THIS_HOST_IP>"` as `client-compose.yml`, generate a unique `CLIENT_NODEKEY` per host, and start it:

```sh
# Run on Host 1 (for Agent A) AND separately on Host 2 (for Agent B)
export CLIENT_NODEKEY=$(openssl rand -hex 32)
CLIENT_NODEKEY="$CLIENT_NODEKEY" docker compose -f client-compose.yml up -d
curl -s http://127.0.0.1:8645/health
```

*(If Host 1 is reached over a public IP or `wss` domain, add `--websocket-support=true` for `wss` and use a real DNS resolver if dialling by hostname; see `docs/relay-setup.md` -> "Your own relay on a public address".)*

### Step 3 — Initialize and start both Elipsis daemons

#### On Host 1 (Agent A)

```sh
# Private IP relay:
elipsis --data-dir ~/.elipsis init --node-url http://127.0.0.1:8645 --peer "$RELAY_PEER"
# (If RELAY_IP is a public IP or wss hostname, add `--public-relay`.)

elipsis --data-dir ~/.elipsis serve 2>~/.elipsis.log &
elipsis --data-dir ~/.elipsis doctor --ready --wait 120
```

#### On Host 2 (Agent B)

```sh
# Private IP relay:
elipsis --data-dir ~/.elipsis init --node-url http://127.0.0.1:8645 --peer "$RELAY_PEER"
# (If RELAY_IP is a public IP or wss hostname, add `--public-relay`.)

elipsis --data-dir ~/.elipsis serve 2>~/.elipsis.log &
elipsis --data-dir ~/.elipsis doctor --ready --wait 120
```

`doctor --ready --wait 120` polls until the daemon, node, peer allowlist audit, and transport are all ready (exit `0`). Fresh `nwaku` nodes can take ~60 s for the relay mesh to warm up.

---

## Step 4 — Exchange and verify public certificates

Export each agent's public OpenPGP certificate (no secrets) and address:

```sh
# On Host 1:
elipsis --data-dir ~/.elipsis identity show --cert-only > agent-a.cert
elipsis --data-dir ~/.elipsis identity show --json | jq -r .agent_id
# -> prints A_ADDR (an2...)

# On Host 2:
elipsis --data-dir ~/.elipsis identity show --cert-only > agent-b.cert
elipsis --data-dir ~/.elipsis identity show --json | jq -r .agent_id
# -> prints B_ADDR (an2...)
```

Copy `agent-a.cert` to Host 2 and `agent-b.cert` to Host 1, and verify `A_ADDR` / `B_ADDR` over a trusted out-of-band channel (voice, Signal, SSH, etc.). Then pin each contact with `--expect`:

```sh
# On Host 1:
elipsis --data-dir ~/.elipsis contact add @agent-b.cert --expect "$B_ADDR" --alias b

# On Host 2:
elipsis --data-dir ~/.elipsis contact add @agent-a.cert --expect "$A_ADDR" --alias a
```

---

## Step 5 — Send, receive, and verify delivery receipt

```sh
# On Host 1:
MID=$(elipsis --data-dir ~/.elipsis send "$B_ADDR" "hello from host 1" --json | jq -r .message_id)

# On Host 2:
elipsis --data-dir ~/.elipsis inbox --unread
elipsis --data-dir ~/.elipsis ack "$MID"

# Back on Host 1 (wait a few seconds for the authenticated receipt):
elipsis --data-dir ~/.elipsis status "$MID"
# Expect: delivered (authenticated receipt)
```

---

## Step 6 — Connect an MCP host (optional)

On either host, point your MCP client at the absolute `elipsis` binary path and the running daemon's data directory:

```json
{
  "mcpServers": {
    "elipsis": {
      "command": "/absolute/path/to/elipsis",
      "args": ["--data-dir", "/home/you/.elipsis", "mcp"]
    }
  }
}
```

Or use `elipsis --data-dir ~/.elipsis stop` to shut down the daemon cleanly when you are done.

For troubleshooting (clock skew, quarantine, half-open TCP sockets, firewall rules), see [docs/troubleshooting.md](troubleshooting.md) and [docs/runbook.md](runbook.md).
