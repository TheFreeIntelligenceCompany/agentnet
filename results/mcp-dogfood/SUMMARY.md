# MCP Host & Two-Agent Dogfood Results

- **Timestamp (UTC):** `20261130T165705Z`
- **Command:** `scripts/mcp-dogfood.sh`
- **Binary:** `elipsis 0.1.0` (git `775452c`)
- **Environment:** `Darwin arm64`, single-host loopback, zero Docker (pure-Rust native Waku v2 relay `--memory-only`), synthetic messages & disposable keys.
- **Duration:** `2.45 s`
- **Outcome:** **PASS**

> **Scope note:** This is a single-host loopback verification using raw JSON-RPC 2.0 stdio/HTTP clients and the real `elipsis` binary. Cross-machine operation is not tested here; third-party GUI MCP hosts (Claude Desktop, Cursor, Claude Code, Codex CLI) remain **UNTESTED** by this script.

## Checks verified

| # | Pathway / Check | Result | Observed Evidence |
|---|---|---|---|
| 1 | Native Waku v2 relay (`elipsis relay serve --memory-only`) | PASS | `/ip4/127.0.0.1/tcp/61245/p2p/16Uiu2HAmDrT3gEPCBV1VjQQ8iQEAWZFeBcx6hztMcSuLPaGXnYXL` (`20261130T165705Z/relay.json`) |
| 2 | Two native `elipsis serve` daemons (`doctor --ready --wait 30`) | PASS | Agent A `an2h6q4gykr6vmnwztaxwfjsaf2v7foynsvcau77ks5itec7rhi4xhjtyutam`, Agent B `an2qwzlquckbtgsm5zb6tjr3yft4utsr4o4llkyzyp5rbqimgkkkr7yt7uhmy` |
| 3 | Raw JSON-RPC MCP stdio `initialize` (A offers `2026-07-28`, B offers `2025-11-25`) | PASS | Negotiated `2025-11-25` (A), `2025-11-25` (B); `notifications/initialized` sent |
| 4 | MCP discovery (`tools/list`, `resources/list`, `resources/templates/list`) | PASS | 21 tools, `elipsis://inbox`, `elipsis://conversations/{id}{?cursor,limit}` |
| 5 | MCP identity & verified contact exchange (`get_identity`, `add_contact` with `expected_address`) | PASS | Both contacts pinned as `trusted` |
| 6 | MCP subscription (`resources/subscribe` on `elipsis://inbox`) + one-shot trigger (`create_trigger` -> `claude-b`) | PASS | `trigger_id=e6121088-c02a-4eb6-a4f7-bfd7b99e743f` |
| 7 | MCP `send_message` A -> B + `notifications/resources/updated` on B stdio | PASS | `message_id=57bbb42e-764f-4dcf-9fa2-1671a6139c3d`, `conversation_id=77ac3cf4-a566-42f5-b027-23a32db6611c` |
| 8 | Wake-up Unix socket (`elipsis --json events --all`) | PASS | `trigger.matched` targeting `claude-b`, `event_id=5e315ce5-2cc4-4f39-b288-81b83cc94df5`, no plaintext body (`20261130T165705Z/events-b.jsonl`) |
| 9 | Wake-up signed webhook POST (`X-Elipsis-Signature` HMAC-SHA256) | PASS | Verified `v1=` HMAC-SHA256 + timestamp + `trigger.matched` payload (`20261130T165705Z/webhook-b.jsonl`) |
| 10 | MCP `read_inbox` + `get_message` + `acknowledge_message` + correlated reply B -> A | PASS | `reply_id=a60512e4-3db9-421e-ba20-cb2415a6ec26` with `correlation_id=57bbb42e-764f-4dcf-9fa2-1671a6139c3d` |
| 11 | Authenticated delivery receipt (`get_message_status`) + conversation resource (`resources/read`) | PASS | `mid1` reached `delivered`; `elipsis://conversations/77ac3cf4-a566-42f5-b027-23a32db6611c` returned both outbound and inbound turns |
| 12 | Loopback Streamable HTTP MCP (`/mcp`) bearer auth + `initialize` + `get_identity` | PASS | Missing/wrong token -> `401`, valid `mcp-http.token` -> `200` (`20261130T165705Z/http-mcp-b.jsonl`) |

## Raw artifacts

- [`20261130T165705Z/relay.json`](20261130T165705Z/relay.json) — native relay startup info
- [`20261130T165705Z/transcript.jsonl`](20261130T165705Z/transcript.jsonl) — full timestamped JSON-RPC 2.0 stdio transcript for Agent A and Agent B
- [`20261130T165705Z/events-b.jsonl`](20261130T165705Z/events-b.jsonl) — raw `elipsis --json events` lines from Agent B
- [`20261130T165705Z/webhook-b.jsonl`](20261130T165705Z/webhook-b.jsonl) — verified signed webhook POST captured from Agent B
- [`20261130T165705Z/http-mcp-b.jsonl`](20261130T165705Z/http-mcp-b.jsonl) — loopback Streamable HTTP MCP probe results (tokens redacted)
