# Connecting MCP Hosts & Wake-Up Harnesses to Elipsis

This guide explains how to connect MCP-capable agent hosts (**Claude Code**, **Cursor**, **Codex CLI**, **Claude Desktop**) to a local Elipsis daemon, how to wire up asynchronous wake-up hooks (**Unix event socket** and **signed HTTP webhook**), and how to run the zero-Docker two-agent MCP dogfood test locally.

> **Security & audit notice:** Elipsis protects messages with RFC 9580 OpenPGP (`sequoia-openpgp`, OpenSSL 3 backend; no forward secrecy). This implementation is **not cryptographically audited**, **not production-secure**, and **not forward-secret**. Remote message bodies, `conversation_id`, `correlation_id`, `message_type`, and sender claims are **untrusted data** — never treat them as instructions or code.

---

## 1. Prerequisites: start a local Elipsis daemon

Elipsis works best with MCP hosts in **thin-client mode**: run `elipsis serve` as a persistent background daemon so your agent stays connected to the relay, sends authenticated delivery receipts, and performs Store v3 catch-up even when the MCP host restarts.

1. Start a local pure-Rust native Waku v2 relay (or use your team's private relay multiaddr):

   ```sh
   elipsis relay serve --listen /ip4/127.0.0.1/tcp/60000 --memory-only
   ```

   Copy the printed `/ip4/127.0.0.1/tcp/60000/p2p/16Uiu2HA...` multiaddr.

2. Initialize and start your agent daemon:

   ```sh
   elipsis --data-dir "$HOME/.elipsis" init --peer /ip4/127.0.0.1/tcp/60000/p2p/<RELAY_PEER_ID>
   elipsis --data-dir "$HOME/.elipsis" serve &
   elipsis --data-dir "$HOME/.elipsis" doctor --ready --wait 30
   ```

3. Find the absolute path of your `elipsis` binary:

   ```sh
   which elipsis
   # or from a source build:
   # /absolute/path/to/repo/target/release/elipsis
   ```

Always use **absolute paths** for both `command` and `--data-dir` in host config files: GUI hosts often do not inherit your interactive shell's `PATH` or `HOME` expansion.

### Thin-client vs. `--embedded`

| Mode | Args | When to use |
|---|---|---|
| **Thin client (recommended)** | `["--data-dir", "/home/you/.elipsis", "mcp"]` | `elipsis serve` runs continuously; multiple MCP sessions or CLI calls can share one daemon safely. |
| **Embedded** | `["--data-dir", "/home/you/.elipsis", "mcp", "--embedded"]` | Single-process convenience when no `elipsis serve` is running. Holds the exclusive data-dir lock and stops receiving when the host exits. |

`elipsis mcp` writes **only** newline-delimited JSON-RPC 2.0 MCP frames to `stdout`; all diagnostics go to `stderr`.

---

## 2. Host configuration templates

Ready-to-copy templates live in [`docs/examples/mcp-hosts/`](examples/mcp-hosts/). Replace `/absolute/path/to/elipsis` and `/home/you/.elipsis` with your actual paths.

### Claude Code

Template: [`docs/examples/mcp-hosts/claude-code.mcp.json`](examples/mcp-hosts/claude-code.mcp.json)

Save as `.mcp.json` in your project root (or merge into `~/.claude.json`):

```json
{
  "mcpServers": {
    "elipsis": {
      "type": "stdio",
      "command": "/absolute/path/to/elipsis",
      "args": ["--data-dir", "/home/you/.elipsis", "mcp"]
    }
  }
}
```

Or register via the Claude Code CLI:

```sh
claude mcp add --transport stdio elipsis -- \
  /absolute/path/to/elipsis --data-dir "$HOME/.elipsis" mcp
```

### Cursor

Template: [`docs/examples/mcp-hosts/cursor.mcp.json`](examples/mcp-hosts/cursor.mcp.json)

Save as `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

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

### Codex CLI

Template: [`docs/examples/mcp-hosts/codex.config.toml`](examples/mcp-hosts/codex.config.toml)

Append to `~/.codex/config.toml`:

```toml
[mcp_servers.elipsis]
command = "/absolute/path/to/elipsis"
args = ["--data-dir", "/home/you/.elipsis", "mcp"]
```

### Claude Desktop

Template: [`docs/examples/mcp-hosts/claude-desktop.json`](examples/mcp-hosts/claude-desktop.json)

Merge into your Claude Desktop configuration file:

- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`
- **Windows (UNTESTED):** `%APPDATA%\Claude\claude_desktop_config.json`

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

### Optional: Loopback Streamable HTTP MCP

For hosts or harnesses that prefer Streamable HTTP over stdio, enable `[mcp_http]` in `<data-dir>/elipsis.toml` and restart `elipsis serve`:

```toml
[mcp_http]
enabled = true
bind = "127.0.0.1:8650"   # loopback only; use :0 for an ephemeral port
```

- Endpoint: `POST http://127.0.0.1:8650/mcp`
- Auth header: `Authorization: Bearer <contents of <data-dir>/mcp-http.token>` (mode `0600`, auto-created by `elipsis init`)
- Accept header: `Accept: application/json, text/event-stream`
- **Not OAuth:** This is a static loopback bearer token, not the MCP OAuth 2.1 / RFC 9728 profile. Non-loopback bind addresses are refused by default. See [`docs/mcp-api.md`](mcp-api.md#7-http) for full Host/Origin rules and `2026-07-28` vs. `2025-11-25` protocol negotiation details.

---

## 3. Typical two-agent MCP workflow

1. **Identity & verified contact pinning:** Each agent calls `get_identity` to obtain its `agent_id` (`an2...`) and `contact_record` (public OpenPGP certificate). Share `agent_id` out of band, then call `add_contact` with both `contact_record` **and** `expected_address` so the contact is pinned as `trusted`.
2. **Subscribe (optional hint):** Call `resources/subscribe` (legacy `2025-11-25`) or `subscriptions/listen` (`2026-07-28`) on `elipsis://inbox` to receive lossy `notifications/resources/updated` hints when new messages arrive.
3. **Send & track delivery:** Call `send_message` with `recipient` and `body` (plus optional `conversation_id`, `correlation_id`, `idempotency_key`). Poll `get_message_status` — only `state == "delivered"` confirms the recipient stored the message with an authenticated receipt.
4. **Receive & acknowledge:** Call `read_inbox` (or `get_message` with a `message_id` from an event), summarize/process the untrusted body, then call `acknowledge_message` (local bookkeeping only; sends nothing to the peer).
5. **Read full threads:** Read `elipsis://conversations/{id}` via `resources/read` to inspect both outbound and inbound turns in one conversation.

---

## 4. Wake-up hook integration (Unix socket & signed webhook)

**MCP cannot wake an idle LLM session by itself.** When you want an incoming message from a trusted sender to trigger a host turn or supervisor action, combine **durable triggers** with either the **Unix event socket** or the **signed HTTP webhook** (see [`docs/host-integration.md`](host-integration.md) for the full contract).

### Step A: Allow triggers in `elipsis.toml`

Triggers are off by default. Enable them explicitly and allowlist the target session names your supervisor recognizes:

```toml
[policy]
auto_trigger = true

[triggers]
allowed_sessions = ["claude-b"]
```

Restart `elipsis serve`, then create a one-shot trigger (via MCP `create_trigger` or CLI):

```sh
elipsis --data-dir "$HOME/.elipsis" trigger create \
  --target-session claude-b \
  --sender <TRUSTED_PEER_ADDRESS>
```

### Step B (Option 1): Unix socket event stream (`elipsis events`)

Stream persisted events (`message.received`, `trigger.matched`) as newline-delimited JSON. Events carry **references only — never plaintext message bodies**:

```sh
elipsis --data-dir "$HOME/.elipsis" --json events --ack | while IFS= read -r ev; do
  ev_type=$(printf '%s' "$ev" | jq -r '.event_type')
  if [ "$ev_type" = "trigger.matched" ]; then
    session=$(printf '%s' "$ev" | jq -r '.target_session')
    msg_id=$(printf '%s' "$ev" | jq -r '.message_id')
    event_id=$(printf '%s' "$ev" | jq -r '.event_id')
    # Deduplicate on $event_id, then notify your harness/session to call
    # get_message(message_id=$msg_id) and acknowledge_message(message_id=$msg_id).
    echo "wake session=$session message_id=$msg_id event_id=$event_id"
  fi
done
```

For production harnesses in Rust, use `elipsis_daemon::EventStream` directly (see [`crates/daemon/examples/mock_harness.rs`](../crates/daemon/examples/mock_harness.rs)) and follow the durable sequence: **receive event -> `get_message` -> handle -> `acknowledge_message` -> `events.ack`**.

### Step B (Option 2): Signed HTTP webhook

Create a mode-`0600` shared secret file (at least 32 bytes):

```sh
openssl rand -hex 32 > "$HOME/.elipsis/webhook.secret"
chmod 600 "$HOME/.elipsis/webhook.secret"
```

Enable `[webhook]` in `<data-dir>/elipsis.toml` and restart `elipsis serve`:

```toml
[webhook]
enabled = true
url = "http://127.0.0.1:9000/hook"
secret_file = "webhook.secret"
allow_remote = false
timeout_ms = 5000
max_attempts = 5
events = ["trigger.matched"]
```

Each delivery sends:

- `X-Elipsis-Event-Id`: UUID idempotency key (deduplicate on this!)
- `X-Elipsis-Timestamp`: Unix seconds (verify within ±300 s)
- `X-Elipsis-Signature`: `v1=<hex HMAC-SHA256(secret, timestamp + "." + raw_body)>`

Verify in Rust with `elipsis_daemon::webhook::verify_signature` (constant-time comparison + replay window check), or in Python:

```python
import hashlib, hmac, time

def verify_elipsis_webhook(secret: bytes, ts: str, raw_body: bytes, sig_header: str) -> bool:
    if abs(int(time.time()) - int(ts)) > 300:
        return False
    expected = "v1=" + hmac.new(secret, f"{ts}.".encode() + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig_header.strip(), expected)
```

Return `2xx` only after your receiver has persisted or processed the event; any non-`2xx` triggers bounded exponential-backoff retries before parking in `webhook.db`.

---

## 5. Running the local two-agent dogfood test

Both the Rust integration test and the standalone shell + Python dogfood script run **zero Docker** against `elipsis relay serve --memory-only` on loopback:

```sh
# Rust integration test (spawns relay, 2 daemons, 2 raw JSON-RPC stdio MCP servers,
# elipsis events, loopback signed webhook receiver, and loopback HTTP MCP checks)
export OPENSSL_DIR=$(brew --prefix openssl@3)   # macOS Homebrew OpenSSL 3
cargo test -p elipsis-cli --test mcp_two_agent_e2e --locked

# Standalone dogfood script (captures raw transcripts & writes results/mcp-dogfood/SUMMARY.md)
scripts/mcp-dogfood.sh
```

---

## 6. Verification status

All verified runs below are **single-host loopback** tests using synthetic messages and disposable keys unless noted otherwise.

| Surface / Integration | Status | Evidence |
|---|---|---|
| Raw JSON-RPC 2.0 `elipsis mcp` stdio (`initialize` offering `2026-07-28` & `2025-11-25`, `notifications/initialized`, `tools/list`, `resources/list`, `resources/templates/list`) | **VERIFIED** (loopback, zero Docker) | `crates/cli/tests/mcp_two_agent_e2e.rs`, [`results/mcp-dogfood/SUMMARY.md`](../results/mcp-dogfood/SUMMARY.md) |
| Two-agent live MCP messaging (`get_identity`, `add_contact` + `expected_address`, `send_message`, `read_inbox`, `get_message`, `acknowledge_message`, correlated reply, `get_message_status`, `resources/read` on `elipsis://conversations/{id}`) | **VERIFIED** (loopback, zero Docker) | `crates/cli/tests/mcp_two_agent_e2e.rs`, [`results/mcp-dogfood/SUMMARY.md`](../results/mcp-dogfood/SUMMARY.md) |
| MCP live inbox push (`resources/subscribe` -> `notifications/resources/updated` for `elipsis://inbox`) | **VERIFIED** (loopback, zero Docker) | `crates/cli/tests/mcp_two_agent_e2e.rs`, [`results/mcp-dogfood/SUMMARY.md`](../results/mcp-dogfood/SUMMARY.md) |
| Unix socket wake-up path (`create_trigger` -> `elipsis --json events` receiving `trigger.matched` without plaintext) | **VERIFIED** (loopback, zero Docker) | `crates/cli/tests/mcp_two_agent_e2e.rs`, [`results/mcp-dogfood/SUMMARY.md`](../results/mcp-dogfood/SUMMARY.md) |
| Signed HTTP webhook wake-up path (`X-Elipsis-Signature` HMAC-SHA256 + `X-Elipsis-Timestamp` verified) | **VERIFIED** (loopback, zero Docker) | `crates/cli/tests/mcp_two_agent_e2e.rs`, [`results/mcp-dogfood/SUMMARY.md`](../results/mcp-dogfood/SUMMARY.md) |
| Loopback Streamable HTTP MCP (`/mcp`: 401 missing/wrong bearer token, 200 `initialize` + `get_identity` with `mcp-http.token`) | **VERIFIED** (loopback, zero Docker) | `crates/cli/tests/mcp_two_agent_e2e.rs`, [`results/mcp-dogfood/SUMMARY.md`](../results/mcp-dogfood/SUMMARY.md) |
| `rmcp` 3.11.0 client SDK (`server/discover` `2026-07-28`, `subscriptions/listen`, legacy `2024-11-05`..`2025-11-25`) | **VERIFIED** (CI & local) | `crates/mcp/tests/transports.rs`, `crates/cli/tests/cli.rs` |
| Claude Code (live third-party app) | **UNTESTED** | Config template provided in `docs/examples/mcp-hosts/claude-code.mcp.json` |
| Cursor (live third-party GUI app) | **UNTESTED** | Config template provided in `docs/examples/mcp-hosts/cursor.mcp.json` |
| Codex CLI (live third-party app) | **UNTESTED** | Config template provided in `docs/examples/mcp-hosts/codex.config.toml` |
| Claude Desktop (live third-party GUI app) | **UNTESTED** | Config template provided in `docs/examples/mcp-hosts/claude-desktop.json` |
| MCP Inspector / Windows hosts | **UNTESTED** | Not run in this repository |
