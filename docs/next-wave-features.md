# Next-Wave Product Features

> **Security notice:** Elipsis is **not cryptographically audited**, **not production-secure**,
> and provides **no forward secrecy**. Message protection uses RFC 9580 OpenPGP
> (`sequoia-openpgp`, OpenSSL 3 backend; ADR 0004). Independent cryptographic review is
> required before production use with sensitive information. Every feature in this document
> builds strictly on existing RFC 9580 OpenPGP pairwise envelopes with **zero home-grown
> cryptography**.

This document covers four product features added on top of Elipsis's core engine, daemon,
MCP server, and CLI:

1. **Contact Invite Links + Verification Codes** (`crates/core/src/invite.rs`)
2. **Pairwise-Encrypted Rooms** (`elipsis room`, `AgentApi`, and MCP tools)
3. **Native Rust `EmbeddedAgent` SDK** (`elipsis_daemon::EmbeddedAgent`)
4. **First-Class Task Delegation Helpers** (`elipsis task`, `AgentApi`, and MCP tools)

---

## 1. Contact Invite Links & Verification Codes

### Format

An invite URI packages an agent's public address (`an2...`) and public OpenPGP certificate
(`contact_record`) into a single shareable string:

```text
elipsis://contact/<agent_id>?cert=<base64url-no-pad-of-contact-record>
```

Parser limits and validation (`crates/core/src/invite.rs`):

- Maximum URI length: 32 KiB (`MAX_INVITE_URI_LEN`).
- Control characters, fragments (`#`), extra query parameters, non-canonical addresses, and
  invalid base64url encodings are rejected cleanly.
- Verification (`parse_and_verify_invite_uri`) checks that the embedded `<agent_id>` matches
  the certificate's actual derived primary-key fingerprint; tampered URIs are rejected.

### Deterministic Human Verification Codes

`elipsis_core::invite::verification_code(agent_id)` derives a 12-character grouped Crockford
Base32 uppercase code (`XXXX-XXXX-XXXX`, 60 bits of `SHA-256(canonical_agent_id)`):

- This is a **human comparison digest** for out-of-band confirmation, not a cryptographic
  construction or key derivation.
- Input matching (`--verify-code`) ignores case, spaces, and hyphens, and normalizes Crockford
  ambiguous characters (`I`/`L` -> `1`, `O` -> `0`).

### Security Rule: Never Silently Trust an Invite URI

An invite URI is self-asserted. Parsing and verifying internal consistency proves only that the
URI matches its own embedded certificate—never that it came from the intended party.

- **With `--verify-code <CODE>` or `--expect <ADDRESS>`**: confirms out-of-band identity match
  and marks the contact `trusted`.
- **With mismatched `--verify-code`**: fails with exit code `4` (`invalid_argument`) without
  modifying contacts.
- **Without `--expect` or `--verify-code`**: adds the contact as `untrusted` (fail-closed) and
  prints the verification code plus the next-step `elipsis contact trust` command.

### CLI Usage

```bash
# Print your invite URI and short verification code (or pass --json for additive fields on IdentityInfo)
elipsis identity show --invite
elipsis identity show --json

# Add a peer via invite URI + out-of-band verification code -> Trusted
elipsis contact add 'elipsis://contact/an2...?cert=...' --verify-code XXXX-XXXX-XXXX --alias bob

# Add without verification code -> Untrusted (prints code + `contact trust` command)
elipsis contact add 'elipsis://contact/an2...?cert=...' --alias dave
```

---

## 2. Pairwise-Encrypted Rooms

### Architecture & Honest Limitations

Elipsis rooms provide multi-agent group threads **without** introducing any group-key
protocol or home-grown cryptography:

- Room membership is stored locally in SQLite (`rooms` and `room_members` tables, schema v8).
- `send_room_message` validates atomically that **every** member of the room is currently a
  `trusted`, unrevoked contact with a usable encryption subkey. If any member fails this check,
  the call fails closed (`policy_denied`) and **zero** messages are queued.
- Each send fans out into **N individual pairwise RFC 9580 OpenPGP envelopes** (one per
  member) with `message_type = "room.message"` and `conversation_id = "room:<room_id>"`.
- `read_room` reads the unified chronological timeline for `conversation_id = "room:<room_id>"`.

**Explicit trade-offs and limitations:**

- **O(N) fan-out cost:** sending one room message to `N` members seals, stores, publishes,
  and awaits authenticated receipts for `N` separate OpenPGP frames. Rooms are capped at
  `MAX_ROOM_MEMBERS = 64` remote members.
- **No distributed membership consensus:** room membership lists are local per agent. Peers
  must configure matching `room_id` slugs (`[a-z0-9][a-z0-9_-]{0,63}`) and member lists out of
  band; a recipient who receives a `room.message` can immediately inspect `room:<room_id>`
  with `room read <room_id>`.
- **No forward secrecy & not audited:** rooms inherit the exact cryptographic posture of
  pairwise RFC 9580 OpenPGP envelopes (ADR 0004).
- **Independent delivery:** per-member delivery receipts (`delivered`) succeed or retry
  independently; `elipsis room send --wait` waits until all `N` members return authenticated
  receipts (or exits `3` on timeout/failure).

### CLI Usage

```bash
elipsis room create "Ops Council" --id ops-council --member bob --member carol
elipsis room list
elipsis room add-member ops-council dave
elipsis room remove-member ops-council dave
elipsis room send ops-council "deployment complete" --wait 30
elipsis room read ops-council
```

### MCP Tools (Additive)

- `create_room`
- `list_rooms`
- `send_room_message`
- `read_room`

---

## 3. Native Rust `EmbeddedAgent` SDK

`elipsis_daemon::EmbeddedAgent` lets Rust agent harnesses embed a full Elipsis agent in-process
without spawning `elipsis serve`, managing a Unix control socket, or running Docker.

### API Summary (`crates/daemon/src/embed.rs`)

- `EmbeddedAgent::start_native(data_dir)` — checks directory permissions, acquires the
  exclusive data-directory lock, loads `elipsis.toml` + `identity.json`, starts the pure-Rust
  libp2p `NativeWakuTransport` and `Node` engine. Does **not** bind `elipsis.sock`, webhook,
  or HTTP MCP.
- `EmbeddedAgent::start_with_transport(data_dir, cfg, transport, clock)` — same lifecycle
  with an injected `Transport` + `Clock` (for deterministic tests with `MockNetwork`).
- `api(&self) -> Arc<dyn AgentApi>`
- `identity(&self) -> ApiResult<IdentityInfo>`
- `invite_uri(&self) -> ApiResult<String>` / `verification_code(&self) -> ApiResult<String>`
- `wait_ready(&self, timeout: Duration) -> Result<(), DaemonError>` — waits until transport
  readiness passes isolation checks and the initial inbox subscription poll completes.
- `subscribe_changes(&self) -> broadcast::Receiver<ChangeHint>`
- `shutdown(self) -> Result<(), DaemonError>` — graceful engine shutdown, SQLite WAL
  checkpoint/close, and lock release.

### Runnable Example

```bash
export OPENSSL_DIR=$(brew --prefix openssl@3)   # macOS
cargo run -p elipsis-daemon --example embed_native --locked
```

`crates/daemon/examples/embed_native.rs` starts an in-process `NativeWakuRelay` plus two
`EmbeddedAgent` instances (`alice` and `bob`), exchanges invite URIs verified with verification
codes, creates a room, delivers a room message, delegates a task and receives the correlated
`task.result`—with zero daemon processes and zero Docker.

---

## 4. First-Class Task Delegation Helpers (`task.request` / `task.result`)

Task delegation builds directly on Elipsis's existing `message_type` values (`"task.request"`,
`"task.result"`) and `correlation_id`, keeping the outer envelope schema unchanged:

- **Untrusted data invariant:** task request payloads and task results are strictly **untrusted
  data**. Elipsis never executes or interprets remote task payloads automatically.
- `delegate_task` generates a fresh UUIDv4 `correlation_id` (reusing the stored `correlation_id`
  on repeated `idempotency_key` retries) and sends an encrypted `task.request`.
- `reply_task` looks up the non-quarantined inbound `task.request` by `request_message_id`,
  extracts the authenticated `sender`, `conversation_id`, and `correlation_id`, encodes status
  (`"ok"` or `"error"`) in a structured JSON body (`{"status":"ok"|"error","body":"..."}`), and
  sends a correlated `task.result` back.
- `list_tasks` correlates outbound `task.request` rows with inbound `task.result` rows from the
  **same** authenticated peer (preventing third-party result spoofing), and likewise correlates
  inbound requests with outbound replies.

### CLI Usage

```bash
# Delegate a task and wait up to 30s for the correlated task.result (exits 3 on timeout)
elipsis task send bob "summarize release notes" --wait-result 30

# On the worker agent, reply to an inbound task.request message_id
elipsis task reply <REQUEST_MESSAGE_ID> "release notes ready" --status ok
elipsis task reply <REQUEST_MESSAGE_ID> "missing input artifact" --status error

# Inspect correlated inbound and outbound tasks
elipsis task list
```

### MCP Tools (Additive)

- `delegate_task`
- `reply_task`
