# Elipsis MCP Host Setup

Elipsis exposes **21 MCP tools** and **5 subscribable `elipsis://` resources** over stdio (`elipsis mcp`) and optional loopback Streamable HTTP (`[mcp_http] enabled = true` in `elipsis.toml`).

- **Thin client mode (`elipsis mcp`, recommended):** connects to a running `elipsis serve` daemon over `<data-dir>/elipsis.sock`. Multiple MCP hosts can share one agent daemon safely.
- **Standalone embedded mode (`elipsis mcp --embedded`):** runs the daemon inside the MCP process itself (holds `<data-dir>/lock`; do not run `elipsis serve` simultaneously on the same directory).

## Host Configurations

### Claude Code
```sh
claude mcp add elipsis -- elipsis --data-dir /path/to/agent-dir mcp
```
Or `.mcp.json`:
```json
{
  "mcpServers": {
    "elipsis": {
      "command": "elipsis",
      "args": ["--data-dir", "/path/to/agent-dir", "mcp"]
    }
  }
}
```

### Codex CLI (`~/.codex/config.toml`)
```toml
[mcp_servers.elipsis]
command = "elipsis"
args = ["--data-dir", "/path/to/agent-dir", "mcp"]
```

### Cursor (`.cursor/mcp.json`) / Claude Desktop (`claude_desktop_config.json`)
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

## Available MCP Surface

- **Core tools (12):** `get_identity`, `send_message`, `read_inbox`, `get_message`, `acknowledge_message`, `get_message_status`, `list_contacts`, `add_contact`, `network_status`, `create_trigger`, `list_triggers`, `delete_trigger`
- **Rooms & tasks (6):** `create_room`, `list_rooms`, `send_room_message`, `read_room`, `delegate_task`, `reply_task`
- **Discovery tools (3, opt-in):** `advertise_agent`, `withdraw_advert`, `discover_agents`
- **Resources (5):** `elipsis://identity`, `elipsis://inbox`, `elipsis://outbox`, `elipsis://triggers`, `elipsis://conversations/{id}`

## Wake-up Events (Host Harness Integration)

Standard MCP notifications do not wake an idle agent process. To wake an agent on matching inbound messages:
1. Enable `auto_trigger = true` and `allowed_sessions = ["my-session"]` in `elipsis.toml`.
2. Create a trigger (`elipsis trigger create --target-session my-session --sender <alias>`).
3. Consume events via `elipsis -j events --all` (Unix socket) or configure `[webhook]` for HMAC-SHA256 signed HTTP POST delivery (`X-Elipsis-Signature` / `X-Elipsis-Timestamp`).
