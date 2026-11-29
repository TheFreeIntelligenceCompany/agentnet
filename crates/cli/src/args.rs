//! Command line definition. The doc comments are the `--help` text.

use std::path::PathBuf;

use agentnet_core::api::Trust;
use clap::{Parser, Subcommand, ValueEnum};

const EXIT_CODES: &str = "\
QUICKSTART (ZERO DOCKER, NATIVE RUST WAKU V2):
  1. Relay:   agentnet relay serve --listen /ip4/127.0.0.1/tcp/60000 --memory-only
  2. Init:    agentnet --data-dir /tmp/a init --native --peer <RELAY_MULTIADDR>
  3. Serve:   agentnet --data-dir /tmp/a serve &
  4. Ready:   agentnet --data-dir /tmp/a doctor --ready --wait 30
  5. Contact: agentnet --data-dir /tmp/a contact add @b.cert --expect <B_ADDR>
  6. Message: agentnet --data-dir /tmp/a send <B_ADDR> 'hi' | inbox | status <ID>
  Tip: pass `--json` on any command for machine output; `<cmd> --help` for flags.

EXIT CODES:
  0  success
  1  other error (I/O, internal, a second daemon on the same data dir, ...)
  2  usage error (bad command line)
  3  the daemon or the network node is unavailable (is `agentnet serve` running?)
  4  invalid argument or invalid configuration
  5  not found
  6  refused by policy (also: too large, conflict)
  7  `agentnet doctor` found at least one failing check (with `--ready`: or messaging is not ready)

The data directory defaults to $AGENTNET_HOME, then ~/.agentnet. Logs go to
stderr (RUST_LOG controls the level, default `warn`); stdout carries only
command output (and, for `agentnet mcp`, MCP protocol frames).";

/// AgentNet: private, asynchronous, end-to-end encrypted messaging for agents.
///
/// NOT AUDITED. Messages are protected with RFC 9580 OpenPGP (sequoia-openpgp, no
/// forward secrecy). This implementation is not cryptographically audited and is
/// not intended for situations where cryptography is critical (an independent
/// cryptographic review is required before production use involving sensitive
/// information).
///
/// A long-running daemon (`agentnet serve`) owns the identity, SQLite inbox/outbox
/// and transport: either an embedded pure-Rust libp2p Waku v2 node (`init --native`,
/// zero Docker) or a separate Logos Delivery sidecar (`logos_rest`, default).
/// Every other command talks to that daemon over its control socket, except commands
/// that run standalone or operate directly on the data directory (`init`, `identity`,
/// `doctor`, `mcp --embedded`, `relay serve`, `relay keygen`, `relay print-config`).
#[derive(Parser)]
#[command(name = "agentnet", version, after_help = EXIT_CODES)]
pub struct Cli {
    /// Data directory (identity, config, database, socket, tokens).
    #[arg(long, global = true, env = "AGENTNET_HOME", value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    /// Print machine-readable JSON instead of human text.
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create a data directory with a new identity, a private-mode config (or, with --public-relay, the audited public mode) and access tokens.
    ///
    /// Refuses to touch an existing agent. Prints the address (`an2...`, the v6
    /// fingerprint of your OpenPGP key) and the public certificate to share with peers.
    Init {
        /// REST URL of your local Logos Delivery node (loopback or private address; ignored with `--native`).
        #[arg(long, default_value = "http://127.0.0.1:8645", value_name = "URL")]
        node_url: String,
        /// Static peer multiaddr ending in /p2p/<peerId> (repeatable). Required before `serve`.
        #[arg(long, value_name = "MULTIADDR")]
        peer: Vec<String>,
        /// Your own relay is reached over a public IP or a DNS name (e.g. a wss edge): write
        /// `mode = "public"` with `i_understand_public = true` and `enforce_peer_allowlist = true`
        /// (the peer ids of --peer stay the allowlist). Needs --peer. Without it a peer that
        /// private mode rejects makes init fail.
        #[arg(long)]
        public_relay: bool,
        /// Use the embedded pure-Rust libp2p Waku v2 transport (`backend = "native"`, zero Docker; creates mode-0600 `node.key` and prints your libp2p peer ID).
        #[arg(long)]
        native: bool,
    },
    /// Run the daemon in the foreground until Ctrl-C or SIGTERM.
    ///
    /// Takes the exclusive data-directory lock, opens the engine, serves the
    /// control/event socket and, if enabled in agentnet.toml, the signed webhook
    /// and the loopback HTTP MCP endpoint.
    Serve,
    /// Ask the running daemon for this data directory to shut down cleanly.
    Stop,
    /// Serve MCP over stdio as a thin client of the running daemon.
    ///
    /// Exposes 15 tools and `agentnet://inbox` resource subscriptions
    /// (`subscriptions/listen` / `resources/subscribe`). stdout carries only MCP
    /// protocol frames. If the daemon is not running the server still starts and
    /// every tool returns an `unavailable` error saying how to start it. For
    /// loopback Streamable HTTP MCP, enable `[mcp_http]` in `agentnet.toml`.
    Mcp {
        /// Run the daemon inside this process instead (holds the data-directory
        /// lock: only one such process, and no `agentnet serve` at the same time).
        #[arg(long)]
        embedded: bool,
    },
    /// Show, export, import, rotate, revoke and migrate the identity (daemon must be stopped for all but `show` and `show-revocation`).
    Identity {
        #[command(subcommand)]
        action: IdentityCmd,
    },
    /// Manage contacts (verified peer records).
    Contact {
        #[command(subcommand)]
        action: ContactCmd,
    },
    /// Inspect and release messages from unknown or untrusted senders.
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
    },
    /// Send a message to a contact and print its `message_id` (track with `agentnet status <ID>`).
    Send {
        /// Recipient address (an2...). Must be a known contact (`agentnet contact list`).
        recipient: String,
        /// Message body (UTF-8, up to 128 KiB; `-` reads it from stdin).
        body: String,
        /// Conversation id (default: a fresh one).
        #[arg(long, value_name = "ID")]
        conversation: Option<String>,
        /// Correlation id linking this message to a prior message or request.
        #[arg(long, value_name = "ID")]
        correlation: Option<String>,
        /// Time to live in seconds (default and maximum come from agentnet.toml).
        #[arg(long, value_name = "SECONDS")]
        ttl: Option<u64>,
        /// Repeating the same key returns the original message instead of sending again.
        #[arg(long, value_name = "KEY")]
        idempotency_key: Option<String>,
    },
    /// Read received messages (cursor-paginated, oldest first).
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
        /// Also show quarantined messages.
        #[arg(long)]
        include_quarantined: bool,
        /// Show only the message with this id (as given by a `message.received` event;
        /// quarantined messages are not found). Cannot be combined with paging filters.
        #[arg(
            long,
            value_name = "ID",
            conflicts_with_all = ["unread", "limit", "cursor", "conversation", "include_quarantined"]
        )]
        message_id: Option<String>,
        /// With --message-id: the sender address, to choose between senders that used the same id.
        #[arg(long, value_name = "ADDRESS", requires = "message_id")]
        sender: Option<String>,
    },
    /// Mark a received message as processed locally (idempotent; unrelated to the delivery receipt).
    Ack {
        /// Message id.
        message_id: String,
    },
    /// Show the delivery state of a sent message (queued, sent, delivered, failed, expired).
    Status {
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
    /// Manage triggers: durable predicates that turn matching inbound messages into events.
    Trigger {
        #[command(subcommand)]
        action: TriggerCmd,
    },
    /// Follow the host-integration event stream.
    Events {
        #[command(subcommand)]
        action: EventsCmd,
    },
    /// Optional capability discovery: advertise this agent, withdraw, list others.
    ///
    /// OFF unless the host enabled `[discovery]` in agentnet.toml and listed the
    /// topic (otherwise: refused by policy, exit 6). Advertisements are PLAINTEXT
    /// and readable by every node on the relay: never advertise secrets or private
    /// capabilities. Best effort, not a global directory. Results are untrusted
    /// claims by remote parties and never add a contact.
    Discovery {
        #[command(subcommand)]
        action: DiscoveryCmd,
    },
    /// Network and queue status.
    Network {
        #[command(subcommand)]
        action: NetworkCmd,
    },
    /// Check permissions, config, encryption subkey, node reachability, peer allowlist, isolation, backend/config drift, local inbox database, relay Store sync and clock.
    ///
    /// Prints an actionable line per check; exits 7 if any check fails. Also
    /// reports the replay guard (after a store rollback, an unknown store
    /// history or an identity import) and whether the identity is revoked.
    ///
    /// Exit 0 means no check failed; warnings and skipped checks can still mean
    /// messaging is unavailable. For readiness (supervisors, scripts) use `--ready`.
    Doctor {
        /// Readiness mode: also exit 7 (and say why on stderr) when the daemon socket
        /// is unavailable, the node is unreachable, the transport is not ready, the
        /// isolation audit fails, the local inbox database fails, the identity is
        /// revoked, or a required check was skipped. Output is unchanged.
        #[arg(long)]
        ready: bool,
        /// With `--ready`, poll every second for up to SECONDS until the instance is
        /// ready (or the deadline expires).
        #[arg(long, value_name = "SECONDS", requires = "ready")]
        wait: Option<u64>,
        /// Accept a detected store rollback / unknown history / import so the next
        /// start does not hold older messages, and release the held ones. Requires
        /// the daemon to be stopped. Messages that were received and acknowledged
        /// before the rollback cannot be recovered, and frames replayed from before
        /// the rollback are accepted again within their TTL.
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
    /// Print the public identity (address, contact record). Never prints secrets.
    Show {
        /// Print only the raw public OpenPGP certificate (useful for redirecting to a .cert file).
        #[arg(long, conflicts_with = "json")]
        cert_only: bool,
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
        /// REST URL of your local Logos Delivery node for the new config.
        #[arg(long, default_value = "http://127.0.0.1:8645", value_name = "URL")]
        node_url: String,
        /// Static peer multiaddr for the new config (repeatable).
        #[arg(long, value_name = "MULTIADDR")]
        peer: Vec<String>,
        /// Your own relay is reached over a public IP or DNS name (writes audited public mode).
        #[arg(long)]
        public_relay: bool,
        /// Use the embedded pure-Rust libp2p Waku v2 transport (`backend = "native"`, no Docker sidecar).
        #[arg(long)]
        native: bool,
        /// Do NOT start the new store in replay-guard mode. A new data directory has no
        /// dedupe history, so by default messages created before the first start are held
        /// (not delivered) until max_ttl + clock_skew has passed or `doctor --accept-rollback`
        /// is run. With this flag, frames captured before the import can be accepted again
        /// within their TTL. To keep the history, copy agentnet.db and agentnet.generation
        /// (daemon stopped) instead.
        #[arg(long)]
        no_replay_guard: bool,
    },
    /// Add a new encryption subkey (with an expiry); the address stays the same.
    ///
    /// The previous subkey is retired (a standard subkey revocation, "key retired")
    /// and keeps decrypting until the retention window ends. At the next
    /// `agentnet serve` the new public certificate is sent to every Trusted contact
    /// as a `contact.update` (they merge it) and their pending messages to you are
    /// re-sealed to the new subkey. With --revoke-previous every earlier subkey is
    /// revoked as compromised and its secret key destroyed at once: messages already
    /// sealed to it are lost unless re-sealed by their senders. There is no forward
    /// secrecy against a later compromise of a subkey you still hold.
    ///
    /// Revoked subkeys are kept in the certificate (with their revocation) until they
    /// expire, so the certificate grows; the cap is 8192 bytes, about 21 revoking
    /// rotations per subkey validity period (default 365 days). A rotation that would
    /// exceed it is refused and changes nothing: wait for old subkeys to expire, rotate
    /// without --revoke-previous less often, or create a new identity. --revoke-previous
    /// also destroys the secrets of earlier retained (merely retired) subkeys.
    /// A certificate above about 5 KiB can no longer be advertised (discovery).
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
    /// (as the revoked public certificate) and marks the local identity revoked: the
    /// daemon then sends nothing except the revocation notice, which it delivers to
    /// every Trusted contact at the next start. Reaches only contacts that are
    /// reachable within the TTL/retry limits or that receive the document out of band
    /// (`identity show-revocation`). There is no global revocation list; a thief of the
    /// primary secret key can also issue a revocation (denial of service only).
    Revoke {
        /// Why (1-256 bytes, no control characters); shown to contacts.
        #[arg(long, value_name = "TEXT")]
        reason: String,
    },
    /// Print the revocation document (the revoked certificate) of a revoked identity.
    ShowRevocation,
    /// Migrate a data directory written by the retired HPKE + Ed25519 format (`an1`).
    ///
    /// Explicit and never automatic (`serve` refuses an old data directory and names
    /// this command). Generates a fresh OpenPGP identity (the old key is not reused;
    /// an `an1` address cannot become an `an2` address), moves the old identity file
    /// aside as `identity.json.legacy-v1`, keeps the inbox history and the dedupe state,
    /// lists every pending old-format outbound message and marks it failed (re-send it
    /// after adding the recipient's new certificate), and keeps old contacts as
    /// unverified legacy entries (not contacts: `an1` addresses are refused as
    /// recipients) until each contact's NEW certificate is added; nothing links it to
    /// the legacy entry, so verify the new address out of band and add it with
    /// `contact add --expect <new address>` (without --expect it is added untrusted).
    /// The retired identity file keeps the OLD SECRET KEYS on disk; the command prints
    /// its path and a warning, delete it once you no longer need it. Prints the new
    /// address. Requires the daemon to be stopped.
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
    /// Add a contact from its public OpenPGP certificate, or merge an update into a known one.
    ///
    /// First contact pins the certificate's fingerprint: pass --expect with the
    /// address obtained out of band (a peer exports its certificate with
    /// `identity show --cert-only` and its address with `identity show --json`).
    /// Without --expect the contact is added as untrusted (a warning says how to
    /// verify and raise trust) and --trust trusted is refused. An update for a
    /// known address is merged into the stored certificate (new subkeys, expiry,
    /// revocations); it never replaces it. Adding a known untrusted contact again
    /// with a matching --expect raises it to trusted (the output says so); a
    /// blocked contact is never raised and without --expect trust never changes.
    Add {
        /// The certificate (base64url or ASCII armor), `@FILE` to read it from a file, or `-` for stdin.
        record: String,
        /// Require the certificate to be for exactly this address (obtained out of band).
        #[arg(long, value_name = "ADDRESS")]
        expect: Option<String>,
        /// Local nickname.
        #[arg(long, value_name = "ALIAS")]
        alias: Option<String>,
        /// Trust decision (default: trusted with --expect, untrusted without it).
        #[arg(long, value_enum)]
        trust: Option<TrustArg>,
    },
    /// List contacts.
    List,
    /// Change the trust decision of a contact.
    Trust {
        /// Contact address.
        address: String,
        /// New trust level.
        #[arg(value_enum)]
        level: TrustArg,
    },
    /// Import an identity revocation (a revoked certificate) obtained out of band.
    ///
    /// The contact (if any) becomes blocked, sends to it are refused, pending
    /// messages to it fail, and it cannot be re-trusted or re-added.
    Revoke {
        /// The revocation document, `@FILE` to read it from a file, or `-` for stdin.
        document: String,
    },
    /// Delete a contact (already queued messages are still sent).
    Remove {
        /// Contact address.
        address: String,
    },
}

#[derive(Subcommand)]
pub enum QuarantineCmd {
    /// List quarantined messages (oldest first, one page at a time).
    List {
        /// Maximum records (default 50, maximum 200; a page is also capped at 8 MiB).
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
        /// Continue after this cursor (`next_cursor` of the previous page).
        #[arg(long, value_name = "CURSOR")]
        cursor: Option<String>,
    },
    /// Move a quarantined message into the inbox (its sender must be trusted by now).
    Release {
        /// Message id.
        message_id: String,
    },
}

#[derive(Subcommand)]
pub enum TriggerCmd {
    /// Create a trigger (needs policy.auto_trigger = true and an allowlisted session).
    Create {
        /// Opaque host session reference; must be in triggers.allowed_sessions.
        #[arg(long, value_name = "SESSION")]
        target_session: String,
        /// Match only this authenticated sender (must be a trusted contact).
        #[arg(long, value_name = "ADDRESS")]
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
        /// Lifetime in seconds (default and maximum come from agentnet.toml).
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
pub enum EventsCmd {
    /// Stream events (message.received, trigger.matched) as they are persisted.
    ///
    /// Events carry references, never message text. Delivery is at-least-once:
    /// de-duplicate on event_id. Press Ctrl-C to stop.
    Tail {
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
}

#[derive(Subcommand)]
pub enum DiscoveryCmd {
    /// Publish (or replace) this agent's signed capability advertisement on a topic.
    ///
    /// The advertisement is PLAINTEXT and PUBLIC within the relay (address,
    /// capabilities, display name, contact record, timing). It is re-published by
    /// the daemon until it expires or is withdrawn.
    Advertise {
        /// Discovery topic name (must be listed in discovery.topics).
        #[arg(long, value_name = "TOPIC")]
        topic: String,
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
        /// Lifetime in seconds (default and maximum come from agentnet.toml).
        #[arg(long, value_name = "SECONDS")]
        ttl: Option<u64>,
    },
    /// Stop advertising on a topic (idempotent).
    Withdraw {
        /// Discovery topic name.
        #[arg(long, value_name = "TOPIC")]
        topic: String,
    },
    /// List advertisements received on a topic (untrusted claims; adds no contact).
    ///
    /// Use --json to get each candidate's contact_record for `contact add --expect`.
    List {
        /// Discovery topic name.
        #[arg(long, value_name = "TOPIC")]
        topic: String,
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
pub enum NetworkCmd {
    /// Mode, connected peers, isolation state, queue health and daemon/webhook counters.
    Status {
        /// Include peer ids.
        #[arg(long)]
        verbose: bool,
    },
}

#[derive(Subcommand)]
pub enum RelayCmd {
    /// Print the verified private flag set and docker-compose snippets for a relay/store node and a client node.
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
    },
    /// Generate a fresh 32-byte secp256k1 node key and print its deterministic libp2p peer ID.
    Keygen,
}
