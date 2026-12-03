# Elipsis CLI & JSON Reference (Agent Cheatsheet)

Use `-d <DIR>` (`--data-dir`) and `-j` (`--json`) on every command for reliable machine parsing.
Stdout carries pure JSON (and `elipsis mcp` protocol frames); diagnostics and human errors go to stderr.

## Exit Codes

| Code | Meaning | Typical Recovery |
|---|---|---|
| `0` | Success | — |
| `1` | Internal / I/O / lock contention | Check if another `elipsis serve` holds `<dir>/lock` |
| `2` | Bad CLI syntax / usage | Run `elipsis <cmd> --help` |
| `3` | Daemon or network unavailable / `--wait` timeout | Start `elipsis -d <dir> serve` or verify relay connectivity with `doctor` |
| `4` | Invalid argument / config / ambiguous alias / mismatched `--verify-code` | Fix flag or disambiguate alias with full `an2...` address |
| `5` | Not found (unknown alias, message, room) | Check `contact list`, `inbox`, or `room list` |
| `6` | Policy denied (untrusted sender, revoked key, discovery disabled, body too large) | Trust contact (`contact trust`), check `elipsis.toml` |
| `7` | `elipsis doctor` found a failing check (or `--ready` not yet ready) | Inspect `doctor` output lines |

## Verified JSON Shapes (`-j` / `--json`)

- **`relay serve [--background] [--ready-file <FILE>] [--log-file <FILE>]`:**
  `{"pid": 12345, "peer_id": "16Uiu2HA...", "cluster_id": 66, "multiaddrs": ["/ip4/127.0.0.1/tcp/<port>/p2p/16Uiu2HA..."], "memory_only": true}`
  *(Optional `"metrics_addr"` when `--metrics-listen` is set; optional `"log_file"` with `--background` when logging to disk.)*
- **`init --peer <MULTIADDR>`:**
  `{"address": "an2...", "invite_uri": "elipsis://contact/an2...?cert=...", "verification_code": "XXXX-XXXX-XXXX", "contact_record": "...", "backend": "native", "peer_id": "16Uiu2HA...", "data_dir": "...", "peers_configured": true}`
- **`serve --background [--wait-ready <SECS>] [--log-file <FILE>]`:**
  `{"started": true, "ready": true, "pid": 12346, "data_dir": "...", "log_file": "..."}`
  *(Detaches into its own process group and waits until messaging is ready; stop later with `elipsis -d <DIR> stop`.)*
- **`identity` / `identity show`:**
  `{"agent_id": "an2...", "contact_record": "...", "invite_uri": "elipsis://contact/an2...?cert=...", "verification_code": "XXXX-XXXX-XXXX", "inbox_topic": "...", "revoked": false, ...}`
- **`doctor --ready --wait 30 -q`:**
  `{"ready": true, "data_dir": "..."}` *(without `-q`, returns the full 14-item check array)*
- **`contact add <URI_OR_CERT> --verify-code <CODE> --alias <NAME>`:**
  `{"address": "an2...", "alias": "bob", "trust": "trusted", "inbox_topic": "...", "revoked": false, ...}`
- **`send <RECIPIENT> <BODY> [--reply-to <MID>] [--wait [SECS]]`:**
  - Without `--wait`: `{"message_id": "<uuid>", "status": "queued", "conversation_id": "<uuid>", "expires_at": ..., "deduplicated": false}`
  - With `--wait`: returns `MessageStatus` once `state == "delivered"` (`{"message_id": "<uuid>", "state": "delivered", "recipient": "an2...", "conversation_id": "...", ...}`).
- **`inbox [--unread] [--sender <CONTACT>] [--type <TYPE>] [--conversation <ID>] [--wait [SECS]] [--ack]`:**
  `{"records": [{"message_id": "...", "sender": "an2...", "sender_alias": "alice", "message_type": "message|room.message|task.request|task.result", "conversation_id": "...", "correlation_id": "...", "body": "...", "acknowledged": false, ...}], "next_cursor": "...", "has_more": false}`
  *(Note: `sender_alias` is included whenever the sender has a contact alias.)*
- **`status` (no arg):**
  `{"network": {"ready": true, "mode": "private", "connected_peers": 1, "isolation_violation": null, ...}, "daemon": {...}}`
- **`status <MESSAGE_ID>`:**
  `{"message_id": "...", "state": "queued|sent|delivered|failed|expired", ...}`
- **`room create <NAME> [--id <SLUG>] [--member <CONTACT>]...`:**
  `{"room_id": "ops", "name": "Ops", "members": ["an2..."], "created_at": ...}`
- **`room send <ROOM_ID> <BODY> [--wait [SECS]]`:**
  `{"room_id": "ops", "conversation_id": "room:ops", "deliveries": [{"recipient": "an2...", "message_id": "...", "status": "queued|delivered", ...}]}`
- **`room read <ROOM_ID>`:**
  `{"conversation_id": "room:ops", "entries": [{"direction": "outbound|inbound", "message_id": "...", "peer": "an2...", "peer_alias": "bob", "body": "...", ...}], "next_cursor": "...", "has_more": false}`
  *(Note: `room list` only lists locally created rooms; `room read <ROOM_ID>` works for received room messages even before creating the room locally.)*
- **`task send <RECIPIENT> <BODY> [--wait-result [SECS]] [--no-ack]`:**
  - Without `--wait-result`: `{"message_id": "...", "correlation_id": "...", "conversation_id": "...", "state": "queued", ...}`
  - With `--wait-result`: waits (event-driven), auto-acks the result unless `--no-ack`, and returns `{"request_message_id": "...", "result_message_id": "...", "correlation_id": "...", "conversation_id": "...", "sender": "an2...", "sender_alias": "bob", "status": "ok|error", "body": "...", "acknowledged": true, ...}`
- **`task wait [<SECONDS>] [--sender <CONTACT>]`:**
  Waits (event-driven) for one pending inbound `task.request` and returns a single `TaskSummary` object (`{"direction": "inbound", "request_message_id": "...", "correlation_id": "...", "peer": "an2...", "peer_alias": "alice", "request_body": "...", "task_status": "pending", ...}`).
- **`task reply <REQUEST_MESSAGE_ID> <BODY> [--status ok|error] [--wait [SECS]] [--no-ack]`:**
  Auto-acks `<REQUEST_MESSAGE_ID>` unless `--no-ack`. Without `--wait`: `{"message_id": "...", "status": "queued", "conversation_id": "...", ...}`; with `--wait`: returns `MessageStatus` (`state: "delivered"`).
- **`task list`:**
  Array of `TaskSummary` objects (each includes `peer_alias` when known).

## Common Pitfalls & Tips

1. **Unknown senders are quarantined by default (`unknown_senders = "quarantine"`):**
   If B didn't add A as a `Trusted` contact before A sent a message, the message lands in quarantine. Fix: add & trust A (`contact add ... --verify-code ...`), then `elipsis -d <B> inbox --quarantined` and `elipsis -d <B> inbox --release <MESSAGE_ID>`.
2. **Short data-dir paths:**
   Unix domain sockets have a 100-byte path limit on macOS/Linux. Prefer short paths like `/tmp/el-a`.
3. **One daemon per data directory:**
   `elipsis serve` holds an exclusive file lock (`<dir>/lock`). Never run two `elipsis serve` (or `elipsis serve` + `elipsis mcp --embedded`) against the same directory.
4. **Offline delivery & Store v3 catch-up:**
   If a peer is temporarily offline, `send` without `--wait` queues & publishes to the relay Store v3 (`state: sent`). When the peer restarts, it automatically recovers missed frames from Store v3 and sends back an authenticated receipt (`state: delivered`).
5. **Passing large or multiline bodies safely:**
   Use `-` as `<BODY>` to pipe from stdin (e.g. `printf '%s' "$BODY" | elipsis -d "$A" -j send bob - --wait 15`).
6. **Non-loopback relay bindings:**
   `elipsis relay serve --listen /ip4/<IP>/tcp/60000` fails closed unless you pass `--allow-peer <CLIENT_PEER_ID>` (printed by `elipsis init`) for each authorized agent, or explicitly `--open`.
