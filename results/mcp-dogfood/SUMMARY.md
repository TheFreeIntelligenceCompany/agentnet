# MCP Host & Two-Agent Dogfood Results

- **Timestamp (UTC):** `20261130T160338Z`
- **Command:** `scripts/mcp-dogfood.sh`
- **Binary:** `elipsis 0.1.0` (git `4d9e3d9`)
- **Environment:** `Darwin arm64`, single-host loopback, zero Docker (pure-Rust native Waku v2 relay `--memory-only`), synthetic messages & disposable keys.
- **Duration:** `2.55 s`
- **Outcome:** **PASS**

> **Scope note:** This is a single-host loopback verification using raw JSON-RPC 2.0 stdio/HTTP clients and the real `elipsis` binary. Cross-machine operation is not tested here; third-party GUI MCP hosts (Claude Desktop, Cursor, Claude Code, Codex CLI) remain **UNTESTED** by this script.

## Checks verified

| # | Pathway / Check | Result | Observed Evidence |
|---|---|---|---|
| 1 | Native Waku v2 relay (`elipsis relay serve --memory-only`) | PASS | `/ip4/127.0.0.1/tcp/53848/p2p/16Uiu2HAmDa8q9bNhpmcf8GRXCNLeKq3nARZoffRjSig3heaLMzHY` (`20261130T160338Z/relay.json`) |
| 2 | Two native `elipsis serve` daemons (`doctor --ready --wait 30`) | PASS | Agent A `an2pgmrpe7ydrsfxgeaw4dlyyvv6wy45dy3i56qvu7p4ov4jm2o5ihwsl3lai`, Agent B `an2gbdsbrnjcxx43xlhuiprtpu3yds6sczjptv75kladugkeggzihxtw6ugg4` |
| 3 | Raw JSON-RPC MCP stdio `initialize` (A offers `2026-07-28`, B offers `2025-11-25`) | PASS | Negotiated `2025-11-25` (A), `2025-11-25` (B); `notifications/initialized` sent |
| 4 | MCP discovery (`tools/list`, `resources/list`, `resources/templates/list`) | PASS | 15 tools, `elipsis://inbox`, `elipsis://conversations/{id}{?cursor,limit}` |
| 5 | MCP identity & verified contact exchange (`get_identity`, `add_contact` with `expected_address`) | PASS | Both contacts pinned as `trusted` |
| 6 | MCP subscription (`resources/subscribe` on `elipsis://inbox`) + one-shot trigger (`create_trigger` -> `claude-b`) | PASS | `trigger_id=69f5e36d-bb5e-474f-a540-aaca64b81bc7` |
| 7 | MCP `send_message` A -> B + `notifications/resources/updated` on B stdio | PASS | `message_id=327d7282-5642-4b0b-9f9e-cb897a24dbb0`, `conversation_id=9b63a324-3336-487e-aab9-fc2adf5b97b5` |
| 8 | Wake-up Unix socket (`elipsis --json events --all`) | PASS | `trigger.matched` targeting `claude-b`, `event_id=05447988-2224-4eef-964f-8d66243632a7`, no plaintext body (`20261130T160338Z/events-b.jsonl`) |
| 9 | Wake-up signed webhook POST (`X-Elipsis-Signature` HMAC-SHA256) | PASS | Verified `v1=` HMAC-SHA256 + timestamp + `trigger.matched` payload (`20261130T160338Z/webhook-b.jsonl`) |
| 10 | MCP `read_inbox` + `get_message` + `acknowledge_message` + correlated reply B -> A | PASS | `reply_id=defc80c5-6e71-4c81-911b-049a389cdb71` with `correlation_id=327d7282-5642-4b0b-9f9e-cb897a24dbb0` |
| 11 | Authenticated delivery receipt (`get_message_status`) + conversation resource (`resources/read`) | PASS | `mid1` reached `delivered`; `elipsis://conversations/9b63a324-3336-487e-aab9-fc2adf5b97b5` returned both outbound and inbound turns |
| 12 | Loopback Streamable HTTP MCP (`/mcp`) bearer auth + `initialize` + `get_identity` | PASS | Missing/wrong token -> `401`, valid `mcp-http.token` -> `200` (`20261130T160338Z/http-mcp-b.jsonl`) |

## Raw artifacts

- [`20261130T160338Z/relay.json`](20261130T160338Z/relay.json) — native relay startup info
- [`20261130T160338Z/transcript.jsonl`](20261130T160338Z/transcript.jsonl) — full timestamped JSON-RPC 2.0 stdio transcript for Agent A and Agent B
- [`20261130T160338Z/events-b.jsonl`](20261130T160338Z/events-b.jsonl) — raw `elipsis --json events` lines from Agent B
- [`20261130T160338Z/webhook-b.jsonl`](20261130T160338Z/webhook-b.jsonl) — verified signed webhook POST captured from Agent B
- [`20261130T160338Z/http-mcp-b.jsonl`](20261130T160338Z/http-mcp-b.jsonl) — loopback Streamable HTTP MCP probe results (tokens redacted)
