//! Command line definition. The doc comments are the `--help` text.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use elipsis_core::api::{TaskStatus, Trust};

const EXIT_CODES: &str = "\
QUICKSTART (ZERO DOCKER, NATIVE RUST WAKU V2):
  1. Relay:   elipsis -j relay serve --background --listen /ip4/127.0.0.1/tcp/0 --memory-only
  2. Init:    elipsis -d /tmp/a -j init --peer <RELAY_MULTIADDR>   # prints invite_uri & verification_code
  3. Serve:   elipsis -d /tmp/a -j serve --background               # detaches & waits until ready
  4. Contact: elipsis -d /tmp/a contact add <INVITE_URI> --verify-code <CODE> --alias bob
  5. Message: elipsis -d /tmp/a send bob 'hi' --wait 10 | inbox --unread --wait 30 --ack
  Tip: pass `-j` / `--json` on any command for machine output; `<cmd> --help` for flags.

COMMAND GROUPS:
  Setup & daemon:       init, serve, stop, doctor, status
  Messaging:            send, inbox, ack, outbox, room, task
  Identity & contacts:  identity, contact
  Automation & MCP:     mcp, trigger, events, discovery
  Relay:                relay

EXIT CODES:
  0  success
  1  other error (I/O, internal, a second daemon on the same data dir, ...)
  2  usage error (bad command line)
  3  the daemon or the network node is unavailable (is `elipsis serve` running?)
  4  invalid argument or invalid configuration
  5  not found
  6  refused by policy (also: too large, conflict)
  7  `elipsis doctor` found at least one failing check (with `--ready`: or messaging is not ready)

The data directory defaults to $ELIPSIS_HOME, then ~/.elipsis. Logs go to
stderr (RUST_LOG controls the level, default `warn`); stdout carries only
command output (and, for `elipsis mcp`, MCP protocol frames).";

/// Elipsis: private, asynchronous, end-to-end encrypted messaging for agents.
///
/// NOT AUDITED. Messages are protected with RFC 9580 OpenPGP (sequoia-openpgp, no
/// forward secrecy). This implementation is not cryptographically audited and is
/// not intended for situations where cryptography is critical (an independent
/// cryptographic review is required before production use involving sensitive
/// information).
///
/// A long-running daemon (`elipsis serve`) owns the identity, SQLite inbox/outbox
/// and transport: by default an embedded pure-Rust libp2p Waku v2 node (`init`,
/// zero Docker), or a separate Logos Delivery sidecar (`init --node-url <URL>`).
/// Every other command talks to that daemon over its control socket, except commands
/// that run standalone or operate directly on the data directory (`init`, `identity`,
/// `doctor`, `mcp --embedded`, `relay serve`, `relay keygen`, `relay print-config`).
#[derive(Parser)]
#[command(name = "elipsis", version, after_help = EXIT_CODES)]
pub struct Cli {
    /// Data directory (identity, config, database, socket, tokens).
    #[arg(
        short = 'd',
        long,
        global = true,
        env = "ELIPSIS_HOME",
        value_name = "DIR"
    )]
    pub data_dir: Option<PathBuf>,

    /// Print machine-readable JSON instead of human text.
    #[arg(short = 'j', long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create a data directory with a new identity, private-mode config (native zero-Docker by default), and access tokens.
    ///
    /// Defaults to the embedded pure-Rust libp2p Waku v2 transport (`backend = "native"`,
    /// zero Docker, creates mode-0600 `node.key` and prints your libp2p peer ID).
    /// Pass `--node-url <URL>` to configure an external Logos Delivery (`nwaku`) sidecar instead.
    /// Refuses to touch an existing agent.
    Init {
        /// Static peer multiaddr ending in /p2p/<peerId> (repeatable). Required before `serve`.
        #[arg(long, value_name = "MULTIADDR")]
        peer: Vec<String>,
        /// Your own relay is reached over a public IP or DNS name (e.g. a wss edge): write
        /// `mode = "public"` with `i_understand_public = true` and `enforce_peer_allowlist = true`
        /// (the peer ids of --peer stay the allowlist). Needs --peer.
        #[arg(long)]
        public_relay: bool,
        /// Use an external Logos Delivery (`nwaku`) sidecar node at this loopback/private REST URL
        /// (`backend = "logos_rest"`) instead of the default embedded pure-Rust `native` transport.
        #[arg(long, value_name = "URL")]
        node_url: Option<String>,
    },
    /// Run the daemon in the foreground until Ctrl-C or SIGTERM, or detach with `--background`.
    ///
    /// Takes the exclusive data-directory lock, opens the engine, serves the
    /// control/event socket and, if enabled in elipsis.toml, the signed webhook
    /// and the loopback HTTP MCP endpoint. With `--background`, spawns in a fresh
    /// process group (survives shell-tool job cleanup), waits until ready, and prints
    /// the PID and log path.
    Serve {
        /// Detach into a background process group, wait until ready, and return.
        #[arg(short = 'b', long)]
        background: bool,
        /// With `--background`, wait up to SECONDS for messaging readiness (default 30; `0` skips waiting).
        #[arg(
            long,
            default_value_t = 30,
            value_name = "SECONDS",
            requires = "background"
        )]
        wait_ready: u64,
        /// With `--background`, append daemon stdout/stderr to FILE (default: `<data_dir>/daemon.log`).
        #[arg(long, value_name = "FILE", requires = "background")]
        log_file: Option<PathBuf>,
    },
    /// Ask the running daemon for this data directory to shut down cleanly.
    Stop,
    /// Show daemon/network/queue status (no argument) or delivery state of a sent message (`<MESSAGE_ID>`).
    Status {
        /// Optional sent message id; omit to show daemon, peer, isolation and queue status.
        message_id: Option<String>,
        /// Include connected peer ids (only when no `<MESSAGE_ID>` is given).
        #[arg(short = 'v', long, conflicts_with = "message_id")]
        verbose: bool,
    },
    /// Send a message to a contact (by alias or `an2...` address) and print its `message_id`.
    Send {
        /// Recipient contact alias or `an2...` address (`elipsis contact list`).
        recipient: String,
        /// Message body (UTF-8, up to 128 KiB; `-` reads it from stdin).
        body: String,
        /// Wait up to SECONDS (default 30) for the authenticated `delivered` receipt before returning.
        #[arg(long, num_args = 0..=1, default_missing_value = "30", value_name = "SECONDS")]
        wait: Option<u64>,
        /// Conversation id (default: a fresh one).
        #[arg(long, value_name = "ID", conflicts_with = "reply_to")]
        conversation: Option<String>,
        /// Correlation id linking this message to a prior message or request.
        #[arg(long, value_name = "ID", conflicts_with = "reply_to")]
        correlation: Option<String>,
        /// Reply to an inbound message id (inherits its conversation_id and sets correlation_id).
        #[arg(long, value_name = "MESSAGE_ID")]
        reply_to: Option<String>,
        /// Time to live in seconds (default and maximum come from elipsis.toml).
        #[arg(long, value_name = "SECONDS")]
        ttl: Option<u64>,
        /// Repeating the same key returns the original message instead of sending again.
        #[arg(long, value_name = "KEY")]
        idempotency_key: Option<String>,
    },
    /// Read received messages, wait for new ones (`--wait`), inspect quarantine (`--quarantined`), or release a quarantined message (`--release`).
    Inbox {
        /// Only messages not yet acknowledged.
        #[arg(long)]
        unread: bool,
        /// Maximum records (default 50, maximum 200).
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
        /// Continue after this cursor (`next_cursor` of the previous page).
        #[arg(long, value_name = "CURSOR")]
        cursor: Option<String>,
        /// Only this conversation.
        #[arg(long, value_name = "ID")]
        conversation: Option<String>,
        /// Filter by sender alias or `an2...` address (also disambiguates colliding `--message-id`s).
        #[arg(long, value_name = "CONTACT", conflicts_with_all = ["quarantined", "release"])]
        sender: Option<String>,
        /// Filter by message type (`message`, `room.message`, `task.request`, `task.result`).
        #[arg(long = "type", value_name = "TYPE", conflicts_with_all = ["quarantined", "release", "message_id"])]
        message_type: Option<String>,
        /// Wait up to SECONDS (default 30) for at least one matching message to arrive (event-driven; exits 3 on timeout).
        #[arg(
            long,
            num_args = 0..=1,
            default_missing_value = "30",
            value_name = "SECONDS",
            conflicts_with_all = ["quarantined", "release", "message_id"]
        )]
        wait: Option<u64>,
        /// Acknowledge every returned message locally after printing.
        #[arg(long, conflicts_with_all = ["quarantined", "release"])]
        ack: bool,
        /// Also include quarantined messages alongside regular inbox messages.
        #[arg(long)]
        include_quarantined: bool,
        /// List only quarantined messages (oldest first, one page at a time).
        #[arg(
            long,
            conflicts_with_all = ["unread", "conversation", "include_quarantined", "message_id", "release", "sender", "message_type", "wait", "ack"]
        )]
        quarantined: bool,
        /// Move a quarantined message into the inbox (its sender must be trusted by now).
        #[arg(
            long,
            value_name = "ID",
            conflicts_with_all = ["unread", "limit", "cursor", "conversation", "include_quarantined", "quarantined", "message_id", "sender", "message_type", "wait", "ack"]
        )]
        release: Option<String>,
        /// Show only the message with this id (as given by a `message.received` event;
        /// quarantined messages are not found). Cannot be combined with paging filters.
        #[arg(
            long,
            value_name = "ID",
            conflicts_with_all = ["unread", "limit", "cursor", "conversation", "include_quarantined", "quarantined", "release", "message_type", "wait"]
        )]
        message_id: Option<String>,
    },
    /// Mark a received message as processed locally (idempotent; unrelated to the delivery receipt).
    Ack {
        /// Message id.
        message_id: String,
    },
    /// List sent messages and their delivery state (cursor-paginated, newest first).
    Outbox {
        /// Continue after this cursor (`next_cursor` of the previous page).
        #[arg(long, value_name = "CURSOR")]
        cursor: Option<String>,
        /// Maximum records (default 50, maximum 200).
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
    },
    /// Show (default), export, import, rotate, or revoke the identity (daemon must be stopped for all but `show`).
    Identity {
        #[command(subcommand)]
        action: Option<IdentityCmd>,
    },
    /// Manage contacts (verified peer records).
    Contact {
        #[command(subcommand)]
        action: ContactCmd,
    },
    /// Manage pairwise-encrypted rooms (O(N) fan-out over individual OpenPGP messages).
    Room {
        #[command(subcommand)]
        action: RoomCmd,
    },
    /// Delegate tasks (`task.request`), reply with results (`task.result`), and list correlated tasks.
    Task {
        #[command(subcommand)]
        action: TaskCmd,
    },
    /// Serve MCP over stdio as a thin client of the running daemon.
    ///
    /// Exposes 21 tools and `elipsis://inbox` resource subscriptions. stdout
    /// carries only MCP protocol frames. If the daemon is not running the server
    /// still starts and every tool returns an `unavailable` error saying how to
    /// start it. For loopback Streamable HTTP MCP, enable `[mcp_http]` in `elipsis.toml`.
    Mcp {
        /// Run the daemon inside this process instead (holds the data-directory
        /// lock: only one such process, and no `elipsis serve` at the same time).
        #[arg(long)]
        embedded: bool,
    },
    /// Manage triggers: durable predicates that turn matching inbound messages into events.
    Trigger {
        #[command(subcommand)]
        action: TriggerCmd,
    },
    /// Stream host-integration events (`message.received`, `trigger.matched`) as they are persisted.
    ///
    /// Events carry references, never message text. Delivery is at-least-once:
    /// de-duplicate on `event_id`. Press Ctrl-C to stop.
    Events {
        /// Replay events after this cursor first.
        #[arg(long, value_name = "CURSOR", conflicts_with = "all")]
        since: Option<String>,
        /// Replay every retained event first.
        #[arg(long)]
        all: bool,
        /// Acknowledge each event after printing it.
        #[arg(long)]
        ack: bool,
    },
    /// Optional capability discovery: advertise this agent, withdraw, list others.
    ///
    /// OFF unless the host enabled `[discovery]` in elipsis.toml and listed the
    /// topic (otherwise: refused by policy, exit 6). Advertisements are PLAINTEXT
    /// and readable by every node on the relay: never advertise secrets or private
    /// capabilities. Best effort, not a global directory. Results are untrusted
    /// claims by remote parties and never add a contact.
    Discovery {
        #[command(subcommand)]
        action: DiscoveryCmd,
    },
    /// Check permissions, config, encryption subkey, node reachability, peer allowlist, isolation, backend/config drift, local inbox database, relay Store sync and clock.
    ///
    /// Prints an actionable line per check; exits 7 if any check fails. For
    /// readiness (supervisors, scripts) use `--ready`.
    Doctor {
        /// Readiness mode: also exit 7 (and say why on stderr) when the daemon socket
        /// is unavailable, the node is unreachable, the transport is not ready, the
        /// isolation audit fails, the local inbox database fails, the identity is
        /// revoked, or a required check was skipped. Output is unchanged unless `-q` is set.
        #[arg(long)]
        ready: bool,
        /// With `--ready`, poll up to SECONDS until the instance is ready (or the deadline expires).
        #[arg(long, value_name = "SECONDS", requires = "ready")]
        wait: Option<u64>,
        /// With `--ready`, suppress full check output on success and print a single compact ready response.
        #[arg(short = 'q', long, requires = "ready")]
        quiet: bool,
        /// Accept a detected store rollback / unknown history / import so the next
        /// start does not hold older messages, and release the held ones. Requires
        /// the daemon to be stopped.
        #[arg(long)]
        accept_rollback: bool,
    },
    /// Run a standalone pure-Rust Waku v2 relay/Store server, generate node keys, or print Docker nwaku configuration.
    Relay {
        #[command(subcommand)]
        action: RelayCmd,
    },
}

#[derive(Subcommand)]
pub enum IdentityCmd {
    /// Print the public identity (address, certificate, `--invite`, or `--revocation`). Never prints secrets.
    Show {
        /// Print only the raw public OpenPGP certificate (useful for redirecting to a .cert file).
        #[arg(long, conflicts_with_all = ["json", "revocation", "invite"])]
        cert_only: bool,
        /// Print the shareable `elipsis://contact/...` invite URI and short human verification code.
        #[arg(long, conflicts_with_all = ["cert_only", "revocation"])]
        invite: bool,
        /// Print the revocation document (revoked certificate) of a revoked identity.
        #[arg(long, conflicts_with_all = ["cert_only", "invite"])]
        revocation: bool,
    },
    /// Write a passphrase-encrypted (age) export of the identity.
    Export {
        /// Output file (created with mode 0600; never overwritten).
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        /// Read the passphrase from this file (mode 0600) instead of prompting.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
    },
    /// Restore an exported identity into a data directory that has none.
    Import {
        /// Export file written by `identity export`.
        #[arg(long = "in", value_name = "FILE")]
        input: PathBuf,
        /// Read the passphrase from this file (mode 0600) instead of prompting.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        /// Static peer multiaddr for the new config (repeatable).
        #[arg(long, value_name = "MULTIADDR")]
        peer: Vec<String>,
        /// Your own relay is reached over a public IP or DNS name (writes audited public mode).
        #[arg(long)]
        public_relay: bool,
        /// Use an external Logos Delivery (`nwaku`) sidecar node at this REST URL
        /// (`backend = "logos_rest"`) instead of the default embedded pure-Rust `native` transport.
        #[arg(long, value_name = "URL")]
        node_url: Option<String>,
        /// Do NOT start the new store in replay-guard mode. To keep dedupe history,
        /// copy elipsis.db and elipsis.generation (daemon stopped) instead.
        #[arg(long)]
        no_replay_guard: bool,
    },
    /// Add a new encryption subkey (with an expiry); the address stays the same.
    ///
    /// The previous subkey is retired and keeps decrypting until the retention window ends.
    /// With --revoke-previous every earlier subkey is revoked as compromised and its secret
    /// key destroyed immediately. There is no forward secrecy against a later compromise of
    /// a subkey you still hold.
    RotateKem {
        /// Lifetime of the new encryption subkey in days (default 365).
        #[arg(long, value_name = "DAYS")]
        expires_in_days: Option<u64>,
        /// How long the previous key keeps decrypting (default: storage.retention_hours).
        #[arg(long, value_name = "HOURS")]
        keep_hours: Option<u64>,
        /// Revoke every earlier encryption subkey as compromised and destroy its secret key immediately.
        #[arg(long)]
        revoke_previous: bool,
    },
    /// Revoke this identity (the primary key): irreversible for this address.
    ///
    /// Creates a standard OpenPGP key revocation, writes it next to the identity
    /// and marks the local identity revoked: the daemon then sends nothing except
    /// this notice to Trusted contacts. Print it out of band with `identity show --revocation`.
    Revoke {
        /// Why (1-256 bytes, no control characters); shown to contacts.
        #[arg(long, value_name = "TEXT")]
        reason: String,
    },
    /// Migrate a data directory written by the retired HPKE + Ed25519 format (`an1`).
    #[command(hide = true)]
    Migrate,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum TrustArg {
    Trusted,
    Untrusted,
    Blocked,
}

impl From<TrustArg> for Trust {
    fn from(t: TrustArg) -> Self {
        match t {
            TrustArg::Trusted => Trust::Trusted,
            TrustArg::Untrusted => Trust::Untrusted,
            TrustArg::Blocked => Trust::Blocked,
        }
    }
}

#[derive(Subcommand)]
pub enum ContactCmd {
    /// Add a contact from its public OpenPGP certificate or `elipsis://contact/...` invite URI, or merge an update into a known one.
    ///
    /// First contact pins the certificate's fingerprint: pass --expect with the
    /// address or --verify-code with the 12-character verification code obtained
    /// out of band. Without --expect or --verify-code the contact is added as
    /// untrusted and --trust trusted is refused.
    Add {
        /// The certificate (base64url or ASCII armor), `elipsis://contact/...` invite URI, `@FILE` to read from a file, or `-` for stdin.
        record: String,
        /// Require the certificate to be for exactly this address (obtained out of band).
        #[arg(long, value_name = "ADDRESS")]
        expect: Option<String>,
        /// Require the certificate's address to match this 12-char verification code (e.g. XXXX-XXXX-XXXX) obtained out of band.
        #[arg(long, value_name = "CODE")]
        verify_code: Option<String>,
        /// Local nickname (can be used instead of the full address in `send`, `contact`, `room`, `task`, and `trigger`).
        #[arg(long, value_name = "ALIAS")]
        alias: Option<String>,
        /// Trust decision (default: trusted with --expect or --verify-code, untrusted without either).
        #[arg(long, value_enum)]
        trust: Option<TrustArg>,
    },
    /// List contacts.
    List,
    /// Change the trust decision of a contact (by alias or `an2...` address).
    Trust {
        /// Contact alias or `an2...` address.
        contact: String,
        /// New trust level.
        #[arg(value_enum)]
        level: TrustArg,
    },
    /// Import an identity revocation (a revoked certificate) obtained out of band.
    Revoke {
        /// The revocation document, `@FILE` to read it from a file, or `-` for stdin.
        document: String,
    },
    /// Delete a contact (by alias or `an2...` address; already queued messages are still sent).
    Remove {
        /// Contact alias or `an2...` address.
        contact: String,
    },
}

#[derive(Subcommand)]
pub enum RoomCmd {
    /// Create a local pairwise-encrypted room.
    Create {
        /// Display name for the room (1-64 characters).
        name: String,
        /// Optional explicit room_id slug (`[a-z0-9][a-z0-9_-]{0,63}`; default: generated UUIDv4).
        #[arg(long, value_name = "ROOM_ID")]
        id: Option<String>,
        /// Remote member contact alias or `an2...` address (repeatable).
        #[arg(long = "member", value_name = "CONTACT")]
        members: Vec<String>,
    },
    /// List local rooms.
    List,
    /// Add one or more contacts (by alias or `an2...` address) to a room.
    AddMember {
        /// Room identifier.
        room_id: String,
        /// Contact alias(es) or `an2...` address(es) to add.
        #[arg(required = true, value_name = "CONTACT")]
        members: Vec<String>,
    },
    /// Remove one or more contacts (by alias or `an2...` address) from a room.
    RemoveMember {
        /// Room identifier.
        room_id: String,
        /// Contact alias(es) or `an2...` address(es) to remove.
        #[arg(required = true, value_name = "CONTACT")]
        members: Vec<String>,
    },
    /// Send a pairwise-encrypted message to every trusted member of a room.
    Send {
        /// Room identifier.
        room_id: String,
        /// Message body (UTF-8; `-` reads from stdin).
        body: String,
        /// Wait up to SECONDS (default 30) for ALL member receipts to reach `delivered`.
        #[arg(long, num_args = 0..=1, default_missing_value = "30", value_name = "SECONDS")]
        wait: Option<u64>,
        /// Time to live in seconds.
        #[arg(long, value_name = "SECONDS")]
        ttl: Option<u64>,
    },
    /// Read the unified chronological timeline for a room (`conversation_id = room:<room_id>`).
    Read {
        /// Room identifier.
        room_id: String,
        /// Continue after this cursor (`next_cursor` of the previous page).
        #[arg(long, value_name = "CURSOR")]
        cursor: Option<String>,
        /// Maximum entries (default 50, maximum 200).
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum TaskStatusArg {
    Ok,
    Error,
}

impl From<TaskStatusArg> for TaskStatus {
    fn from(s: TaskStatusArg) -> Self {
        match s {
            TaskStatusArg::Ok => TaskStatus::Ok,
            TaskStatusArg::Error => TaskStatus::Error,
        }
    }
}

#[derive(Subcommand)]
pub enum TaskCmd {
    /// Delegate a task (`task.request`) to a contact (by alias or `an2...` address).
    Send {
        /// Recipient contact alias or `an2...` address.
        recipient: String,
        /// Task payload body (UTF-8, untrusted data; `-` reads from stdin).
        body: String,
        /// Wait up to SECONDS (default 30) for a correlated `task.result` reply from the recipient (event-driven; auto-acknowledges the result unless `--no-ack` is set).
        #[arg(long, num_args = 0..=1, default_missing_value = "30", value_name = "SECONDS")]
        wait_result: Option<u64>,
        /// With `--wait-result`, do not automatically acknowledge the received `task.result` in the inbox.
        #[arg(long, requires = "wait_result")]
        no_ack: bool,
        /// Optional conversation id.
        #[arg(long, value_name = "ID")]
        conversation: Option<String>,
        /// Time to live in seconds.
        #[arg(long, value_name = "SECONDS")]
        ttl: Option<u64>,
        /// Optional idempotency key.
        #[arg(long, value_name = "KEY")]
        idempotency_key: Option<String>,
    },
    /// Wait for an inbound pending `task.request` (event-driven; exits 3 on timeout).
    Wait {
        /// Maximum seconds to wait (default 30).
        #[arg(default_value_t = 30, value_name = "SECONDS")]
        seconds: u64,
        /// Only match tasks from this sender alias or `an2...` address.
        #[arg(long, value_name = "CONTACT")]
        sender: Option<String>,
    },
    /// Reply to an inbound `task.request` with a correlated `task.result` (auto-acknowledges the request unless `--no-ack` is set).
    Reply {
        /// `message_id` of the received `task.request` in the inbox.
        request_message_id: String,
        /// Result body text (UTF-8; `-` reads from stdin).
        body: String,
        /// Task outcome status (`ok` or `error`, default `ok`).
        #[arg(long, value_enum, default_value_t = TaskStatusArg::Ok)]
        status: TaskStatusArg,
        /// Wait up to SECONDS (default 30) for the authenticated `delivered` receipt before returning.
        #[arg(long, num_args = 0..=1, default_missing_value = "30", value_name = "SECONDS")]
        wait: Option<u64>,
        /// Do not automatically acknowledge the original `task.request` in the inbox.
        #[arg(long)]
        no_ack: bool,
        /// Time to live in seconds.
        #[arg(long, value_name = "SECONDS")]
        ttl: Option<u64>,
    },
    /// List correlated inbound and outbound tasks (`task.request` / `task.result`).
    List,
}

#[derive(Subcommand)]
pub enum TriggerCmd {
    /// Create a trigger (needs policy.auto_trigger = true and an allowlisted session).
    Create {
        /// Opaque host session reference; must be in triggers.allowed_sessions.
        #[arg(long, value_name = "SESSION")]
        target_session: String,
        /// Match only this authenticated sender alias or `an2...` address (must be a trusted contact).
        #[arg(long, value_name = "CONTACT")]
        sender: Option<String>,
        /// Match only this message type (message, task.request, task.result).
        #[arg(long = "type", value_name = "TYPE")]
        message_type: Option<String>,
        /// Match only this conversation id.
        #[arg(long, value_name = "ID")]
        conversation: Option<String>,
        /// Match only this correlation id.
        #[arg(long, value_name = "ID")]
        correlation: Option<String>,
        /// Keep matching after the first match (default: consumed by the first match).
        #[arg(long)]
        repeat: bool,
        /// Lifetime in seconds (default and maximum come from elipsis.toml).
        #[arg(long, value_name = "SECONDS")]
        expires_in: Option<u64>,
        /// Also match messages already received after this inbox cursor.
        #[arg(long, value_name = "CURSOR")]
        since_cursor: Option<String>,
    },
    /// List triggers.
    List {
        /// Include consumed, expired and deleted triggers.
        #[arg(long)]
        all: bool,
    },
    /// Delete a trigger (idempotent).
    Delete {
        /// Trigger id.
        trigger_id: String,
    },
}

#[derive(Subcommand)]
pub enum DiscoveryCmd {
    /// Publish (or replace) this agent's signed capability advertisement on a topic.
    ///
    /// The advertisement is PLAINTEXT and PUBLIC within the relay. If only one
    /// topic is configured in `discovery.topics`, `--topic` may be omitted.
    Advertise {
        /// Discovery topic name (optional when exactly one topic is configured in `discovery.topics`).
        #[arg(long, value_name = "TOPIC")]
        topic: Option<String>,
        /// A capability as NAME or NAME:DESCRIPTION (repeatable; name is a-z 0-9 . _ -).
        #[arg(
            long = "capability",
            value_name = "NAME[:DESCRIPTION]",
            required = true
        )]
        capability: Vec<String>,
        /// Optional display name (at most 64 characters).
        #[arg(long, value_name = "NAME")]
        display_name: Option<String>,
        /// Lifetime in seconds (default and maximum come from elipsis.toml).
        #[arg(long, value_name = "SECONDS")]
        ttl: Option<u64>,
    },
    /// Stop advertising on a topic (idempotent).
    Withdraw {
        /// Discovery topic name (optional when exactly one topic is configured in `discovery.topics`).
        #[arg(long, value_name = "TOPIC")]
        topic: Option<String>,
    },
    /// List advertisements received on a topic (untrusted claims; adds no contact).
    ///
    /// Use --json to get each candidate's contact_record for `contact add --expect`.
    List {
        /// Discovery topic name (optional when exactly one topic is configured in `discovery.topics`).
        #[arg(long, value_name = "TOPIC")]
        topic: Option<String>,
        /// Only agents advertising a capability with exactly this name.
        #[arg(long, value_name = "NAME")]
        capability: Option<String>,
        /// Maximum results (default 50, maximum 200).
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
        /// Continue after this cursor.
        #[arg(long, value_name = "CURSOR")]
        cursor: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum RelayCmd {
    /// Run a standalone pure-Rust Waku v2 Relay + Store v3 server in the foreground (zero Docker).
    ///
    /// Listens on TCP or WebSocket (`/ws`; terminate TLS `/wss` at a reverse proxy).
    /// Prints the relay's peer ID and full dialable multiaddr(s) on stdout once listening.
    /// Non-loopback listeners fail closed unless `--allow-peer` or `--open` is passed.
    /// Stop with Ctrl-C or SIGTERM.
    Serve {
        /// Listen multiaddr (repeatable, default: /ip4/127.0.0.1/tcp/60000). Use `/tcp/0` for an ephemeral port or append `/ws` behind a TLS proxy (rejects `/wss`).
        #[arg(long, value_name = "MULTIADDR")]
        listen: Vec<String>,
        /// Directory for persistent relay key (`relay.key`), exclusive lock, and shard-locked SQLite Store (`store.sqlite3`; default: `<data_dir>/relay`).
        #[arg(long, value_name = "DIR", conflicts_with = "memory_only")]
        relay_dir: Option<PathBuf>,
        /// Run entirely in memory (ephemeral node key and in-memory SQLite Store; ideal for sandboxes/tests).
        #[arg(long)]
        memory_only: bool,
        /// Waku cluster id (default 66; public presets 1, 2, 3, 16 are rejected by private-mode clients).
        #[arg(long, default_value_t = 66, value_name = "ID")]
        cluster_id: u16,
        /// Optional path to an existing mode-0600 file containing a 64-hex secp256k1 node key (create via `relay keygen`).
        #[arg(long, value_name = "FILE")]
        node_key_file: Option<PathBuf>,
        /// Optional preventive peer-ID allowlist (repeatable; required when listening on a non-loopback address unless `--open` is passed).
        #[arg(long, value_name = "PEER_ID")]
        allow_peer: Vec<String>,
        /// Explicitly allow listening on a non-loopback address without `--allow-peer` (admits any peer matching cluster/shard).
        #[arg(long)]
        open: bool,
        /// Store retention horizon in seconds (default 604800 = 7 days).
        #[arg(long, default_value_t = 604_800, value_name = "SECONDS")]
        retention_seconds: u64,
        /// Maximum stored frames (default 100000).
        #[arg(long, default_value_t = 100_000, value_name = "N")]
        retention_capacity: usize,
        /// Optional HTTP `/healthz` + Prometheus `/metrics` bind address (e.g. `127.0.0.1:9100` or `127.0.0.1:0`; off by default; non-loopback refused unless `--metrics-allow-non-loopback` is set).
        #[arg(long, value_name = "HOST:PORT")]
        metrics_listen: Option<String>,
        /// Explicitly allow `--metrics-listen` to bind a non-loopback address (metrics/health endpoints have no authentication).
        #[arg(long)]
        metrics_allow_non_loopback: bool,
        /// Atomically write startup JSON (`peer_id`, `pid`, `multiaddrs`, ...) to FILE once listening.
        #[arg(long, value_name = "FILE")]
        ready_file: Option<PathBuf>,
        /// Detach into a background process group, wait until listening, and print startup info (`pid`, `peer_id`, `multiaddrs`).
        #[arg(short = 'b', long)]
        background: bool,
        /// With `--background`, append relay stdout/stderr to FILE (default: `<relay_dir>/relay.log`, or discarded with `--memory-only`).
        #[arg(long, value_name = "FILE", requires = "background")]
        log_file: Option<PathBuf>,
    },
    /// Generate a fresh 32-byte secp256k1 node key and print its deterministic libp2p peer ID.
    Keygen,
    /// Print the verified private flag set and docker-compose snippets for a Docker `nwaku` relay/store node and client node.
    ///
    /// Also prints the Tailscale variant, clearly marked UNTESTED.
    PrintConfig {
        /// The relay node's IP address (its --nat=extip and the address in the clients' static peer).
        #[arg(long, value_name = "IP")]
        ip: Option<String>,
        /// The relay node's libp2p peer id (printed by its log and GET /info).
        #[arg(long, value_name = "PEER_ID")]
        peer_id: Option<String>,
        /// The client node's own IP address (its --nat=extip).
        #[arg(long, value_name = "IP")]
        client_ip: Option<String>,
    },
}
