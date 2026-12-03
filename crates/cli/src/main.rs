//! The `elipsis` command line.
//!
//! Logs go to stderr (never stdout). Human output is the default; `--json`
//! prints one machine-readable JSON document per command (`events` prints
//! one JSON object per line).

mod args;
mod doctor;
mod relay;
mod render;

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use args::*;
use clap::Parser;
use elipsis_core::api::*;
use elipsis_core::{Clock, SystemClock};
use elipsis_daemon::datadir::read_secret_file;
use elipsis_daemon::error::DaemonError;
use elipsis_daemon::{offline, Daemon, DaemonConfig, EventStream, RemoteAgent};
use serde::Serialize;
use serde_json::json;

/// Exit codes (also printed in `elipsis --help`).
pub mod exit {
    pub const OK: i32 = 0;
    pub const ERROR: i32 = 1;
    pub const USAGE: i32 = 2; // returned by clap itself
    pub const UNAVAILABLE: i32 = 3;
    pub const INVALID: i32 = 4;
    pub const NOT_FOUND: i32 = 5;
    pub const DENIED: i32 = 6;
    pub const DOCTOR_FAILED: i32 = 7;
}

pub struct CliError {
    pub code: i32,
    pub kind: &'static str,
    pub message: String,
}

impl CliError {
    fn new(code: i32, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            kind,
            message: message.into(),
        }
    }
    fn other(message: impl Into<String>) -> Self {
        Self::new(exit::ERROR, "error", message)
    }
}

impl From<ApiError> for CliError {
    fn from(e: ApiError) -> Self {
        let (code, kind) = match e.code {
            ErrorCode::Unavailable => (exit::UNAVAILABLE, "unavailable"),
            ErrorCode::InvalidArgument => (exit::INVALID, "invalid_argument"),
            ErrorCode::NotFound => (exit::NOT_FOUND, "not_found"),
            ErrorCode::PolicyDenied => (exit::DENIED, "policy_denied"),
            ErrorCode::TooLarge => (exit::DENIED, "too_large"),
            ErrorCode::Conflict => (exit::DENIED, "conflict"),
            ErrorCode::Internal => (exit::ERROR, "internal"),
        };
        Self::new(code, kind, e.message)
    }
}

impl From<DaemonError> for CliError {
    fn from(e: DaemonError) -> Self {
        match e {
            DaemonError::Config(m) => Self::new(
                exit::INVALID,
                "invalid_config",
                format!("invalid configuration: {m}"),
            ),
            other => Self::other(other.to_string()),
        }
    }
}

type CliResult<T> = Result<T, CliError>;

fn default_data_dir() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(h) => PathBuf::from(h).join(".elipsis"),
        None => PathBuf::from(".elipsis"),
    }
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    // Logs go to stderr only: for `elipsis mcp`, stdout carries protocol frames.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .try_init();
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_tracing();
    let json = cli.json;
    let is_mcp = matches!(cli.command, Command::Mcp { .. });
    let dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);
    let code = match run(cli).await {
        Ok(code) => code,
        Err(mut e) => {
            e.message = render::present_error(&dir, &e.message);
            // MCP stdio stdout carries protocol frames only; never print CLI
            // error JSON to stdout even if global `--json` was passed.
            if json && !is_mcp {
                println!(
                    "{}",
                    json!({"error": {"code": e.kind, "message": e.message}})
                );
            }
            eprintln!("error: {}", e.message);
            e.code
        }
    };
    std::process::exit(code);
}

fn print_json<T: Serialize>(v: &T) {
    match serde_json::to_string(v) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("error: cannot encode output: {e}"),
    }
}

fn emit<T: Serialize>(json: bool, v: &T, human: impl FnOnce(&T) -> String) {
    if json {
        print_json(v);
    } else {
        let s = human(v);
        println!("{}", s.trim_end());
    }
}

fn read_bounded_bytes(mut r: impl Read, max: u64, what: &str) -> CliResult<Vec<u8>> {
    let mut buf = Vec::new();
    (&mut r)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CliError::other(format!("reading {what}: {e}")))?;
    if buf.len() as u64 > max {
        return Err(CliError::new(
            exit::INVALID,
            "invalid_argument",
            format!("{what} is too large (max {max} bytes)"),
        ));
    }
    Ok(buf)
}

fn read_text_arg(arg: &str, what: &str) -> CliResult<String> {
    const MAX: u64 = 1024 * 1024;
    if arg == "-" {
        let buf = read_bounded_bytes(std::io::stdin(), MAX, &format!("{what} from stdin"))?;
        return String::from_utf8(buf).map_err(|_| {
            CliError::new(
                exit::INVALID,
                "invalid_argument",
                format!("{what} from stdin is not valid UTF-8"),
            )
        });
    }
    if let Some(path) = arg.strip_prefix('@') {
        let f = std::fs::File::open(path)
            .map_err(|e| CliError::other(format!("reading {path}: {e}")))?;
        let buf = read_bounded_bytes(f, MAX, path)?;
        return String::from_utf8(buf).map_err(|_| {
            CliError::new(
                exit::INVALID,
                "invalid_argument",
                format!("{path} is not valid UTF-8"),
            )
        });
    }
    Ok(arg.to_owned())
}

fn passphrase(file: Option<&Path>, confirm: bool) -> CliResult<String> {
    let raw = match file {
        Some(p) => {
            let b = read_secret_file(p)?;
            String::from_utf8(b).map_err(|_| {
                CliError::new(
                    exit::INVALID,
                    "invalid_argument",
                    "passphrase file is not UTF-8",
                )
            })?
        }
        None => {
            let p = rpassword::prompt_password("Passphrase: ").map_err(|e| {
                CliError::other(format!(
                    "cannot read a passphrase from the terminal ({e}); use --passphrase-file"
                ))
            })?;
            if confirm {
                let again = rpassword::prompt_password("Repeat passphrase: ")
                    .map_err(|e| CliError::other(format!("cannot read a passphrase ({e})")))?;
                if again != p {
                    return Err(CliError::new(
                        exit::INVALID,
                        "invalid_argument",
                        "the passphrases do not match",
                    ));
                }
            }
            p
        }
    };
    let p = raw.trim_end_matches(['\n', '\r']).to_owned();
    if p.is_empty() {
        return Err(CliError::new(
            exit::INVALID,
            "invalid_argument",
            "the passphrase is empty",
        ));
    }
    Ok(p)
}

/// Resolve a CLI contact argument that may be either an `an2...` address
/// (returned as-is with no extra RPC) or a unique contact alias.
async fn resolve_contact(r: &RemoteAgent, dir: &Path, input: &str) -> CliResult<String> {
    if input.starts_with("an2") {
        return Ok(input.to_owned());
    }
    let contacts = r.list_contacts().await?;
    let matches: Vec<&ContactInfo> = contacts
        .iter()
        .filter(|c| c.alias.as_deref() == Some(input))
        .collect();
    match matches.as_slice() {
        [only] => Ok(only.address.clone()),
        [] => Err(CliError::new(
            exit::NOT_FOUND,
            "not_found",
            format!(
                "no contact with alias {input:?}; run `{}` or pass an `an2...` address",
                render::cmd(dir, "contact list")
            ),
        )),
        many => {
            let addrs: Vec<&str> = many.iter().map(|c| c.address.as_str()).collect();
            Err(CliError::new(
                exit::INVALID,
                "invalid_argument",
                format!(
                    "alias {input:?} matches {} contacts ({}); pass the full `an2...` address instead",
                    many.len(),
                    addrs.join(", ")
                ),
            ))
        }
    }
}

/// Resolve an optional `--topic` for `discovery`: when omitted and `elipsis.toml`
/// configures exactly one topic under `[discovery].topics`, select it automatically.
fn resolve_discovery_topic(dir: &Path, topic: Option<String>) -> CliResult<String> {
    if let Some(t) = topic {
        return Ok(t);
    }
    let cfg = DaemonConfig::load(&dir.join("elipsis.toml"))?;
    if !cfg.discovery.enabled {
        return Err(CliError::new(
            exit::DENIED,
            "policy_denied",
            "discovery is disabled in elipsis.toml (set `[discovery] enabled = true` and `topics = [...]`)",
        ));
    }
    match cfg.discovery.topics.as_slice() {
        [only] => Ok(only.clone()),
        [] => Err(CliError::new(
            exit::INVALID,
            "invalid_argument",
            "no discovery topics configured in elipsis.toml; pass --topic <TOPIC>",
        )),
        many => Err(CliError::new(
            exit::INVALID,
            "invalid_argument",
            format!(
                "multiple discovery topics configured ({}); specify --topic <TOPIC>",
                many.join(", ")
            ),
        )),
    }
}

fn adaptive_delay(attempt: u32, fast_ms: u64, max_ms: u64) -> std::time::Duration {
    let ms = if attempt < 4 {
        fast_ms
    } else if attempt < 10 {
        (fast_ms * 2).min(max_ms)
    } else {
        max_ms
    };
    std::time::Duration::from_millis(ms)
}

async fn contact_alias_map(r: &RemoteAgent) -> HashMap<String, String> {
    let Ok(contacts) = r.list_contacts().await else {
        return HashMap::new();
    };
    contacts
        .into_iter()
        .filter_map(|c| c.alias.map(|a| (c.address, a)))
        .collect()
}

fn enrich_inbox_record_json(
    rec: &InboxRecord,
    aliases: &HashMap<String, String>,
) -> serde_json::Value {
    let mut v = serde_json::to_value(rec).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        if let Some(alias) = aliases.get(&rec.sender) {
            obj.insert("sender_alias".into(), json!(alias));
        }
    }
    v
}

fn enrich_task_summary_json(
    t: &TaskSummary,
    aliases: &HashMap<String, String>,
) -> serde_json::Value {
    let mut v = serde_json::to_value(t).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        if let Some(alias) = aliases.get(&t.peer) {
            obj.insert("peer_alias".into(), json!(alias));
        }
    }
    v
}

fn enrich_conversation_entry_json(
    e: &ConversationEntry,
    aliases: &HashMap<String, String>,
) -> serde_json::Value {
    let mut v = serde_json::to_value(e).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        if let Some(alias) = aliases.get(&e.peer) {
            obj.insert("peer_alias".into(), json!(alias));
        }
    }
    v
}

fn open_background_log(path: &Path) -> CliResult<(std::process::Stdio, std::process::Stdio)> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                CliError::other(format!("creating parent dir for {}: {e}", path.display()))
            })?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .map_err(|e| CliError::other(format!("opening log file {}: {e}", path.display())))?;
    let err_file = file
        .try_clone()
        .map_err(|e| CliError::other(format!("duplicating log handle {}: {e}", path.display())))?;
    Ok((
        std::process::Stdio::from(file),
        std::process::Stdio::from(err_file),
    ))
}

fn read_log_snippet(path: &Path) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return String::new();
    };
    let tail = if bytes.len() > 1500 {
        &bytes[bytes.len() - 1500..]
    } else {
        &bytes[..]
    };
    String::from_utf8_lossy(tail).trim().to_owned()
}

fn spawn_detached(
    args: &[std::ffi::OsString],
    stdout: std::process::Stdio,
    stderr: std::process::Stdio,
) -> CliResult<std::process::Child> {
    let exe = std::env::current_exe()
        .map_err(|e| CliError::other(format!("resolving current executable: {e}")))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn()
        .map_err(|e| CliError::other(format!("spawning background process: {e}")))
}

async fn current_event_cursor(r: &RemoteAgent) -> CliResult<Option<String>> {
    let mut cur: Option<String> = None;
    loop {
        let page = r
            .read_events(PageRequest {
                cursor: cur.clone(),
                limit: Some(200),
            })
            .await?;
        if let Some(c) = page.next_cursor {
            cur = Some(c);
        }
        if !page.has_more {
            break;
        }
    }
    Ok(cur)
}

/// Wait until the daemon pushes a new event, a short fallback tick elapses, or `deadline` expires.
/// Returns `false` if `deadline` has been reached.
async fn wait_for_event_or_tick(
    stream: &mut Option<EventStream>,
    deadline: tokio::time::Instant,
    fallback_ms: u64,
) -> bool {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return false;
    }
    let remaining = deadline.saturating_duration_since(now);
    let step = remaining.min(std::time::Duration::from_millis(fallback_ms));
    if let Some(ev_stream) = stream.as_mut() {
        match tokio::time::timeout(step, ev_stream.next()).await {
            Ok(Ok(Some(_))) => true,
            Ok(Ok(None)) | Ok(Err(_)) => {
                *stream = None;
                tokio::time::Instant::now() < deadline
            }
            Err(_) => tokio::time::Instant::now() < deadline,
        }
    } else {
        tokio::time::sleep(step).await;
        tokio::time::Instant::now() < deadline
    }
}

async fn wait_for_delivery(
    r: &RemoteAgent,
    dir: &Path,
    message_id: &str,
    secs: u64,
) -> CliResult<MessageStatus> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
    let mut attempt = 0u32;
    loop {
        let st = r.get_message_status(message_id.to_owned()).await?;
        match st.state {
            DeliveryState::Delivered => return Ok(st),
            DeliveryState::Failed | DeliveryState::Expired => {
                let detail = st
                    .last_error
                    .as_deref()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default();
                return Err(CliError::new(
                    exit::UNAVAILABLE,
                    "delivery_failed",
                    format!(
                        "message {} {}{detail}",
                        st.message_id,
                        render::state(st.state)
                    ),
                ));
            }
            DeliveryState::Queued | DeliveryState::Sent => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(CliError::new(
                        exit::UNAVAILABLE,
                        "timeout",
                        format!(
                            "message {} still {} after {secs}s (check later with `{}`)",
                            st.message_id,
                            render::state(st.state),
                            render::cmd(dir, &format!("status {}", st.message_id))
                        ),
                    ));
                }
                let delay = adaptive_delay(attempt, 25, 100)
                    .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                attempt = attempt.saturating_add(1);
                tokio::time::sleep(delay).await;
            }
        }
    }
}

fn write_ready_file_atomic(path: &Path, content: &str) -> CliResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                CliError::other(format!("creating parent dir for {}: {e}", path.display()))
            })?;
        }
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, content)
        .map_err(|e| CliError::other(format!("writing {}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        CliError::other(format!(
            "renaming {} -> {}: {e}",
            tmp.display(),
            path.display()
        ))
    })
}

async fn run(cli: Cli) -> CliResult<i32> {
    let dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);
    let json = cli.json;
    let remote = || RemoteAgent::new(&dir);
    match cli.command {
        Command::Init {
            node_url,
            peer,
            public_relay,
        } => {
            let native = node_url.is_none();
            let url = node_url.as_deref().unwrap_or("http://127.0.0.1:8645");
            let rep = offline::init_data_dir_with_backend(&dir, url, &peer, public_relay, native)?;
            let out = json!({
                "data_dir": dir,
                "address": rep.identity.agent_id,
                "invite_uri": rep.identity.invite_uri,
                "verification_code": rep.identity.verification_code,
                "contact_record": rep.identity.contact_record,
                "peers_configured": !rep.peers_missing,
                "backend": if native { "native" } else { "logos_rest" },
                "peer_id": rep.peer_id,
            });
            emit(json, &out, |_| {
                let peer_line = match &rep.peer_id {
                    Some(pid) => format!("Native libp2p peer ID: {pid}\n"),
                    None => String::new(),
                };
                let mut s = format!(
                    "Created {} (directory 0700, files 0600)\nAddress: {}\nVerification code: {}\n{peer_line}Invite URI:\n{}\n",
                    dir.display(),
                    rep.identity.agent_id,
                    rep.identity.verification_code,
                    rep.identity.invite_uri,
                );
                if rep.peers_missing {
                    s.push_str(&format!(
                        "\nWARNING: no peers configured. Private mode needs at least one static peer:\n\
                         1. Add `peers = [\"/ip4/<ip>/tcp/60000/p2p/<peerId>\"]` to {} (start a relay with `elipsis relay serve`, or see `elipsis relay print-config`).\n\
                         2. Next: {}",
                        dir.join("elipsis.toml").display(),
                        render::cmd(&dir, "serve")
                    ));
                } else {
                    s.push_str(&format!("\nNext: {}", render::cmd(&dir, "serve")));
                }
                s
            });
        }
        Command::Serve {
            background,
            wait_ready,
            log_file,
        } => {
            if background {
                if !dir.join("elipsis.toml").exists() {
                    return Err(CliError::new(
                        exit::INVALID,
                        "not_initialized",
                        format!(
                            "{} is not initialized (missing elipsis.toml); run `{}` first",
                            dir.display(),
                            render::cmd(&dir, "init --peer <RELAY_MULTIADDR>")
                        ),
                    ));
                }
                let log_path = log_file.unwrap_or_else(|| dir.join("daemon.log"));
                let (out_io, err_io) = open_background_log(&log_path)?;
                let child_args: Vec<std::ffi::OsString> = vec![
                    std::ffi::OsString::from("-d"),
                    dir.as_os_str().to_owned(),
                    std::ffi::OsString::from("serve"),
                ];
                let mut child = spawn_detached(&child_args, out_io, err_io)?;
                let pid = child.id();
                let mut ready = false;
                if wait_ready > 0 {
                    let deadline =
                        tokio::time::Instant::now() + std::time::Duration::from_secs(wait_ready);
                    let mut attempt = 0u32;
                    loop {
                        if let Ok(Some(status)) = child.try_wait() {
                            let snippet = read_log_snippet(&log_path);
                            let detail = if snippet.is_empty() {
                                format!(
                                    "background daemon exited early ({status}); see {}",
                                    log_path.display()
                                )
                            } else {
                                format!(
                                    "background daemon exited early ({status}); see {}:\n{snippet}",
                                    log_path.display()
                                )
                            };
                            return Err(CliError::new(exit::UNAVAILABLE, "daemon_exited", detail));
                        }
                        let checks = doctor::run(&dir).await;
                        let failed = checks.iter().any(|c| c.level == doctor::Level::Fail);
                        let not_ready = doctor::readiness_failures(&dir, &checks);
                        if !failed && not_ready.is_empty() {
                            ready = true;
                            break;
                        }
                        if tokio::time::Instant::now() >= deadline {
                            let reasons = if not_ready.is_empty() {
                                checks
                                    .iter()
                                    .filter(|c| c.level == doctor::Level::Fail)
                                    .map(|c| format!("{}: {}", c.name, c.detail))
                                    .collect::<Vec<_>>()
                                    .join("; ")
                            } else {
                                not_ready.join("; ")
                            };
                            return Err(CliError::new(
                                exit::DOCTOR_FAILED,
                                "not_ready",
                                format!(
                                    "daemon (pid {pid}) started but not ready after {wait_ready}s: {reasons} (log: {})",
                                    log_path.display()
                                ),
                            ));
                        }
                        let delay = adaptive_delay(attempt, 100, 500)
                            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                        attempt = attempt.saturating_add(1);
                        tokio::time::sleep(delay).await;
                    }
                }
                let out = json!({
                    "started": true,
                    "ready": ready,
                    "pid": pid,
                    "data_dir": dir,
                    "log_file": log_path,
                });
                emit(json, &out, |_| {
                    format!(
                        "daemon started (pid {pid}, {}) for {} (log: {}; stop with `{}`)",
                        if ready { "ready" } else { "starting" },
                        dir.display(),
                        log_path.display(),
                        render::cmd(&dir, "stop"),
                    )
                });
            } else {
                let d = Daemon::start(&dir).await?;
                eprintln!(
                    "elipsis daemon running for {} (socket {}); stop with Ctrl-C or SIGTERM",
                    d.node().address(),
                    d.socket_path().display()
                );
                if let Some(a) = d.http_addr() {
                    eprintln!(
                        "HTTP MCP on http://{a}/mcp (bearer token in {})",
                        dir.join("mcp-http.token").display()
                    );
                }
                d.run_until_signal().await?;
            }
        }
        Command::Stop => {
            remote().shutdown().await?;
            let out = json!({"stopped": true, "data_dir": dir});
            emit(json, &out, |_| {
                format!("stopped daemon for {}", dir.display())
            });
        }
        Command::Mcp { embedded } => {
            if embedded {
                let d = Daemon::start(&dir).await?;
                let api = d.api();
                let r = tokio::select! {
                    r = elipsis_mcp::serve_stdio(api) => Some(r),
                    _ = d.shutdown_requested() => None,
                };
                d.shutdown().await;
                if let Some(r) = r {
                    r.map_err(|e| CliError::other(e.to_string()))?;
                }
            } else {
                elipsis_mcp::serve_stdio(Arc::new(remote()))
                    .await
                    .map_err(|e| CliError::other(e.to_string()))?;
            }
        }
        Command::Identity { action } => match action.unwrap_or(IdentityCmd::Show {
            cert_only: false,
            invite: false,
            revocation: false,
        }) {
            IdentityCmd::Show {
                cert_only,
                invite,
                revocation,
            } => {
                if revocation {
                    match offline::show_revocation(&dir)? {
                        Some(doc) => {
                            let v = json!({"revocation": doc});
                            emit(json, &v, |_| doc.clone());
                        }
                        None => {
                            return Err(CliError::new(
                                exit::NOT_FOUND,
                                "not_found",
                                "this identity has not been revoked",
                            ))
                        }
                    }
                } else {
                    let i = offline::show_identity(&dir)?;
                    if cert_only {
                        println!("{}", i.contact_record);
                    } else if invite {
                        emit(json, &i, |i| {
                            format!(
                                "Invite URI: {}\nVerification code: {}\n\nShare the invite URI and send the verification code over a separate channel:\n  elipsis contact add '{}' --verify-code {}",
                                i.invite_uri,
                                i.verification_code,
                                i.invite_uri,
                                i.verification_code,
                            )
                        });
                    } else {
                        emit(json, &i, |i| {
                            format!(
                                "Address: {}\nVerification code: {}\nInbox topic: {}\nCreated: {}\nEncryption subkey expires: {}\nPublic certificate:\n{}\n\nShare with a peer:\n  elipsis contact add '{}' --expect {}\nOr as an invite URI:\n  elipsis contact add '{}' --verify-code {}",
                                i.agent_id,
                                i.verification_code,
                                i.inbox_topic,
                                render::time(i.created_at),
                                i.kem_expires_at.map(render::time).unwrap_or_else(|| "never".into()),
                                i.contact_record,
                                i.contact_record,
                                i.agent_id,
                                i.invite_uri,
                                i.verification_code,
                            )
                        });
                    }
                }
            }
            IdentityCmd::Export {
                out,
                passphrase_file,
            } => {
                let pass = passphrase(passphrase_file.as_deref(), true)?;
                let i = offline::export_identity(&dir, &out, &pass)?;
                let v = json!({"address": i.agent_id, "file": out});
                emit(json, &v, |_| {
                    format!("Exported the identity of {} to {} (age passphrase-encrypted, mode 0600).\nKeep the passphrase safe; do not run the same identity in two places.", i.agent_id, out.display())
                });
            }
            IdentityCmd::Import {
                input,
                passphrase_file,
                node_url,
                peer,
                public_relay,
                no_replay_guard,
            } => {
                let native = node_url.is_none();
                let url = node_url.as_deref().unwrap_or("http://127.0.0.1:8645");
                let pass = passphrase(passphrase_file.as_deref(), false)?;
                let f = std::fs::File::open(&input)
                    .map_err(|e| CliError::other(format!("reading {}: {e}", input.display())))?;
                let bytes = read_bounded_bytes(f, 1024 * 1024, &input.display().to_string())?;
                let rep = offline::import_identity_with_options(
                    &dir,
                    &bytes,
                    &pass,
                    url,
                    &peer,
                    public_relay,
                    native,
                    !no_replay_guard,
                )?;
                let v = json!({
                    "address": rep.identity.agent_id,
                    "data_dir": dir,
                    "peers_configured": !rep.peers_missing,
                    "backend": if native { "native" } else { "logos_rest" },
                    "peer_id": rep.peer_id,
                    "replay_guard": !no_replay_guard,
                });
                emit(json, &v, |_| {
                    let mut s = format!(
                        "Imported identity {} into {}",
                        rep.identity.agent_id,
                        dir.display()
                    );
                    if no_replay_guard {
                        s.push_str("\nWARNING: --no-replay-guard: this directory has no dedupe history; frames captured before the import can be accepted again within their TTL.");
                    } else {
                        s.push_str(&format!("\nReplay guard: messages created before the first start are held until max_ttl + clock_skew has passed (or `{}`). To keep dedupe history, copy elipsis.db and elipsis.generation instead.", render::cmd(&dir, "doctor --accept-rollback")));
                    }
                    if rep.peers_missing {
                        s.push_str(&format!(
                            "\nNo peers configured: edit {} before `{}`.",
                            dir.join("elipsis.toml").display(),
                            render::cmd(&dir, "serve")
                        ));
                    }
                    s
                });
            }
            IdentityCmd::RotateKem {
                expires_in_days,
                keep_hours,
                revoke_previous,
            } => {
                let i = offline::rotate_kem(&dir, keep_hours, revoke_previous, expires_in_days)?;
                emit(json, &i, |i| {
                    let mut s = format!("Added a new encryption subkey to {}.", i.agent_id);
                    if revoke_previous {
                        s.push_str(" All earlier encryption subkeys were revoked as compromised and their secret keys destroyed: messages already sealed to them are lost unless their senders re-seal them after merging the new certificate.");
                    } else {
                        s.push_str(
                            " The previous subkey was retired and keeps decrypting until the retention window ends.",
                        );
                    }
                    s.push_str(&format!("\nAt the next `elipsis serve` every Trusted contact is sent the new certificate (they merge it); you can also give it to peers directly:\n{}", i.contact_record));
                    s
                });
            }
            IdentityCmd::Migrate => {
                let r = offline::migrate_data_dir(&dir)?;
                let store = r.store.clone();
                let v = json!({
                    "address": r.identity.agent_id,
                    "contact_record": r.identity.contact_record,
                    "legacy_identity_file": r.legacy_identity_file,
                    "warning": format!("the retired identity file {} still holds the OLD SECRET KEYS; delete it once you no longer need it", r.legacy_identity_file.display()),
                    "store": store,
                });
                emit(json, &v, |_| {
                    let mut s = format!(
                        "Migrated {} to the OpenPGP format.\nNew address: {}\nPublic certificate (give it to peers; they must verify the address out of band):\n{}\nWARNING: the retired identity file was moved to {} and still holds the OLD SECRET KEYS (the old address can still be impersonated by whoever reads it). Nothing needs it for the new identity. Delete it (`rm`, or a secure-erase tool) as soon as you have checked that the new identity works and you do not need the old keys to read anything; also delete any backup copies of it.\n",
                        dir.display(),
                        r.identity.agent_id,
                        r.identity.contact_record,
                        r.legacy_identity_file.display()
                    );
                    if let Some(st) = &r.store {
                        s.push_str(&format!(
                            "Kept: {} inbox message(s) and {} dedupe record(s).\n",
                            st.inbox_rows, st.seen_rows
                        ));
                        if st.failed_outbox.is_empty() {
                            s.push_str("No pending outbound messages.\n");
                        } else {
                            s.push_str(&format!("{} pending outbound message(s) were NOT converted and are marked failed; re-send them after adding the recipient's new certificate:\n", st.failed_outbox.len()));
                            for m in &st.failed_outbox {
                                s.push_str(&format!(
                                    "  {} to {} ({}, was {})\n",
                                    m.message_id, m.recipient, m.message_type, m.state_before
                                ));
                            }
                        }
                        if st.failed_hidden_rows > 0 {
                            s.push_str(&format!(
                                "{} pending receipt/system row(s) were dropped.\n",
                                st.failed_hidden_rows
                            ));
                        }
                        if st.legacy_contacts.is_empty() {
                            s.push_str("No contacts.\n");
                        } else {
                            s.push_str(&format!("{} old contact(s) are kept as unverified legacy entries (they are not contacts and cannot be sent to) until you add each contact's NEW certificate; verify the new address out of band and use `contact add --expect <new address>` (without --expect it is added untrusted):\n", st.legacy_contacts.len()));
                            for c in &st.legacy_contacts {
                                s.push_str(&format!(
                                    "  {}{}\n",
                                    c.address,
                                    c.alias
                                        .as_deref()
                                        .map(|a| format!(" ({})", render::clean(a)))
                                        .unwrap_or_default()
                                ));
                            }
                        }
                    }
                    s.push_str(&format!("\nNext: {}", render::cmd(&dir, "serve")));
                    s
                });
            }
            IdentityCmd::Revoke { reason } => {
                let r = offline::revoke_identity(&dir, &reason)?;
                let v = json!({"address": r.identity.agent_id, "revocation": r.document});
                emit(json, &v, |_| {
                    format!(
                        "Revoked {}. This is irreversible for this address; the daemon now sends nothing except this revocation notice, which goes to every Trusted contact at the next `elipsis serve`.\nIt reaches only contacts that are reachable within the TTL/retry limits or that get it out of band; there is no global revocation list. Distribute it:\n{}",
                        r.identity.agent_id, r.document
                    )
                });
            }
        },
        Command::Contact { action } => {
            let r = remote();
            match action {
                ContactCmd::Add {
                    record,
                    expect,
                    verify_code,
                    alias,
                    trust,
                } => {
                    let doc = read_text_arg(&record, "contact record")?;
                    let expected_address = if let Some(code) = verify_code {
                        let vc = elipsis_core::invite::verify_contact_input_with_code(
                            &doc,
                            &code,
                            SystemClock.now_ms(),
                        )
                        .map_err(|e| {
                            CliError::new(exit::INVALID, "invalid_argument", e.to_string())
                        })?;
                        let derived = vc.address.to_string();
                        if let Some(exp) = expect {
                            if exp != derived {
                                return Err(CliError::new(
                                    exit::INVALID,
                                    "invalid_argument",
                                    format!(
                                        "contact certificate is for {derived}, not expected {exp}"
                                    ),
                                ));
                            }
                        }
                        Some(derived)
                    } else {
                        expect
                    };
                    let c = r
                        .add_contact(AddContactRequest {
                            contact_record: doc,
                            expected_address,
                            alias,
                            trust: trust.map(Into::into),
                        })
                        .await?;
                    emit(json, &c, |c| render::contact_line_for(&dir, c));
                }
                ContactCmd::Revoke { document } => {
                    let doc = read_text_arg(&document, "revocation document")?;
                    let info = r.import_revocation(doc.trim()).await?;
                    emit(json, &info, |i| {
                        format!(
                            "{} {} (reason: {}); the contact is blocked and cannot be re-trusted",
                            if i.newly_revoked {
                                "revoked"
                            } else {
                                "already revoked:"
                            },
                            i.address,
                            render::clean(&i.reason)
                        )
                    });
                }
                ContactCmd::List => {
                    let l = r.list_contacts().await?;
                    emit(json, &l, |l| {
                        if l.is_empty() {
                            "no contacts".to_owned()
                        } else {
                            l.iter()
                                .map(|c| render::contact_line_for(&dir, c))
                                .collect::<Vec<_>>()
                                .join("\n")
                        }
                    });
                }
                ContactCmd::Trust { contact, level } => {
                    let address = resolve_contact(&r, &dir, &contact).await?;
                    let c = r.set_contact_trust(&address, level.into()).await?;
                    emit(json, &c, |c| render::contact_line_for(&dir, c));
                }
                ContactCmd::Remove { contact } => {
                    let address = resolve_contact(&r, &dir, &contact).await?;
                    let removed = r.remove_contact(&address).await?;
                    emit(
                        json,
                        &json!({"removed": removed, "address": address}),
                        |_| {
                            if removed {
                                format!("removed {address}")
                            } else {
                                format!("{address} was not a contact")
                            }
                        },
                    );
                }
            }
        }
        Command::Room { action } => {
            let r = remote();
            match action {
                RoomCmd::Create { name, id, members } => {
                    let mut resolved = Vec::with_capacity(members.len());
                    for m in members {
                        resolved.push(resolve_contact(&r, &dir, &m).await?);
                    }
                    let room = r
                        .create_room(CreateRoomRequest {
                            room_id: id,
                            name,
                            members: resolved,
                        })
                        .await?;
                    emit(json, &room, render::room);
                }
                RoomCmd::List => {
                    let rooms = r.list_rooms().await?;
                    emit(json, &rooms, |rooms| {
                        if rooms.is_empty() {
                            "no rooms".to_owned()
                        } else {
                            rooms
                                .iter()
                                .map(render::room)
                                .collect::<Vec<_>>()
                                .join("\n")
                        }
                    });
                }
                RoomCmd::AddMember { room_id, members } => {
                    let mut resolved = Vec::with_capacity(members.len());
                    for m in members {
                        resolved.push(resolve_contact(&r, &dir, &m).await?);
                    }
                    let room = r
                        .update_room_members(UpdateRoomMembersRequest {
                            room_id,
                            add: resolved,
                            remove: Vec::new(),
                        })
                        .await?;
                    emit(json, &room, render::room);
                }
                RoomCmd::RemoveMember { room_id, members } => {
                    let mut resolved = Vec::with_capacity(members.len());
                    for m in members {
                        resolved.push(resolve_contact(&r, &dir, &m).await?);
                    }
                    let room = r
                        .update_room_members(UpdateRoomMembersRequest {
                            room_id,
                            add: Vec::new(),
                            remove: resolved,
                        })
                        .await?;
                    emit(json, &room, render::room);
                }
                RoomCmd::Send {
                    room_id,
                    body,
                    wait,
                    ttl,
                } => {
                    let body = if body == "-" {
                        read_text_arg("-", "room message body")?
                    } else {
                        body
                    };
                    let mut resp = r
                        .send_room_message(SendRoomMessageRequest {
                            room_id,
                            body,
                            ttl_seconds: ttl,
                        })
                        .await?;
                    if let Some(secs) = wait {
                        let deadline =
                            tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
                        let mut attempt = 0u32;
                        loop {
                            let mut all_delivered = true;
                            for d in &mut resp.deliveries {
                                if d.status == DeliveryState::Delivered {
                                    continue;
                                }
                                let st = r.get_message_status(d.message_id.clone()).await?;
                                d.status = st.state;
                                match st.state {
                                    DeliveryState::Delivered => {}
                                    DeliveryState::Failed | DeliveryState::Expired => {
                                        let detail = st
                                            .last_error
                                            .as_deref()
                                            .map(|e| format!(": {e}"))
                                            .unwrap_or_default();
                                        return Err(CliError::new(
                                            exit::UNAVAILABLE,
                                            "delivery_failed",
                                            format!(
                                                "room message {} to {} {}{detail}",
                                                st.message_id,
                                                st.recipient,
                                                render::state(st.state)
                                            ),
                                        ));
                                    }
                                    DeliveryState::Queued | DeliveryState::Sent => {
                                        all_delivered = false;
                                    }
                                }
                            }
                            if all_delivered {
                                break;
                            }
                            if tokio::time::Instant::now() >= deadline {
                                let pending: Vec<String> = resp
                                    .deliveries
                                    .iter()
                                    .filter(|d| d.status != DeliveryState::Delivered)
                                    .map(|d| {
                                        format!("{}({})", d.recipient, render::state(d.status))
                                    })
                                    .collect();
                                return Err(CliError::new(
                                    exit::UNAVAILABLE,
                                    "timeout",
                                    format!(
                                        "room {} delivery still pending after {secs}s: {}",
                                        resp.room_id,
                                        pending.join(", ")
                                    ),
                                ));
                            }
                            let delay = adaptive_delay(attempt, 25, 100).min(
                                deadline.saturating_duration_since(tokio::time::Instant::now()),
                            );
                            attempt = attempt.saturating_add(1);
                            tokio::time::sleep(delay).await;
                        }
                    }
                    emit(json, &resp, |res| {
                        let mut lines = vec![format!(
                            "room={} conversation={} recipients={}",
                            render::clean(&res.room_id),
                            render::clean(&res.conversation_id),
                            res.deliveries.len()
                        )];
                        for d in &res.deliveries {
                            lines.push(format!(
                                "  {} to {} message_id={}",
                                render::state(d.status),
                                d.recipient,
                                d.message_id
                            ));
                        }
                        lines.join("\n")
                    });
                }
                RoomCmd::Read {
                    room_id,
                    cursor,
                    limit,
                } => {
                    let page = r
                        .read_room(ReadRoomRequest {
                            room_id,
                            cursor,
                            limit,
                        })
                        .await?;
                    if json {
                        let aliases = contact_alias_map(&r).await;
                        let entries: Vec<serde_json::Value> = page
                            .entries
                            .iter()
                            .map(|e| enrich_conversation_entry_json(e, &aliases))
                            .collect();
                        print_json(&json!({
                            "conversation_id": page.conversation_id,
                            "entries": entries,
                            "next_cursor": page.next_cursor,
                            "has_more": page.has_more,
                        }));
                    } else {
                        emit(false, &page, |p| {
                            if p.entries.is_empty() {
                                return "no messages in room".to_owned();
                            }
                            let mut out = p
                                .entries
                                .iter()
                                .map(render::conversation_entry)
                                .collect::<Vec<_>>()
                                .join("\n");
                            if let (true, Some(c)) = (p.has_more, &p.next_cursor) {
                                out.push_str(&format!("\nmore available: --cursor {c}"));
                            }
                            out
                        });
                    }
                }
            }
        }
        Command::Task { action } => {
            let r = remote();
            match action {
                TaskCmd::Send {
                    recipient,
                    body,
                    wait_result,
                    no_ack,
                    conversation,
                    ttl,
                    idempotency_key,
                } => {
                    let recipient = resolve_contact(&r, &dir, &recipient).await?;
                    let body = if body == "-" {
                        read_text_arg("-", "task payload")?
                    } else {
                        body
                    };
                    let ev_cursor = if wait_result.is_some() {
                        current_event_cursor(&r).await.ok().flatten()
                    } else {
                        None
                    };
                    let resp = r
                        .delegate_task(DelegateTaskRequest {
                            recipient: recipient.clone(),
                            body,
                            conversation_id: conversation,
                            ttl_seconds: ttl,
                            idempotency_key,
                        })
                        .await?;
                    if let Some(secs) = wait_result {
                        let deadline =
                            tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
                        let mut ev_stream = EventStream::connect(&dir, ev_cursor).await.ok();
                        let aliases = contact_alias_map(&r).await;
                        let mut inbox_cursor: Option<String> = None;
                        loop {
                            let page = r
                                .read_inbox(ReadInboxRequest {
                                    cursor: inbox_cursor.clone(),
                                    limit: Some(200),
                                    unread_only: false,
                                    conversation_id: None,
                                    include_quarantined: false,
                                })
                                .await?;
                            for rec in &page.records {
                                if rec.message_type == "task.result"
                                    && rec.sender == recipient
                                    && rec.correlation_id.as_deref()
                                        == Some(resp.correlation_id.as_str())
                                {
                                    if !no_ack {
                                        let _ = r.acknowledge_message(rec.message_id.clone()).await;
                                    }
                                    let (status, result_body) = parse_task_result_body(&rec.body);
                                    let status_str = status.map_or("completed", TaskStatus::as_str);
                                    let mut out = json!({
                                        "request_message_id": resp.message_id,
                                        "result_message_id": rec.message_id,
                                        "correlation_id": resp.correlation_id,
                                        "conversation_id": resp.conversation_id,
                                        "sender": rec.sender,
                                        "status": status_str,
                                        "body": result_body,
                                        "received_at": rec.received_at,
                                        "acknowledged": !no_ack,
                                    });
                                    if let Some(alias) = aliases.get(&rec.sender) {
                                        out["sender_alias"] = json!(alias);
                                    }
                                    let sender_label = aliases
                                        .get(&rec.sender)
                                        .map(|a| format!("{a} ({})", rec.sender))
                                        .unwrap_or_else(|| rec.sender.clone());
                                    emit(json, &out, |_| {
                                        format!(
                                            "task.result [{}] from {} corr={} message_id={}\n    {}",
                                            status_str,
                                            sender_label,
                                            resp.correlation_id,
                                            rec.message_id,
                                            render::clean(&result_body).replace('\n', "\n    ")
                                        )
                                    });
                                    return Ok(exit::OK);
                                }
                            }
                            if let Some(next) = page.next_cursor {
                                inbox_cursor = Some(next);
                            }
                            if page.has_more {
                                continue;
                            }
                            let st = r.get_message_status(resp.message_id.clone()).await?;
                            if matches!(st.state, DeliveryState::Failed | DeliveryState::Expired) {
                                let detail = st
                                    .last_error
                                    .as_deref()
                                    .map(|e| format!(": {e}"))
                                    .unwrap_or_default();
                                return Err(CliError::new(
                                    exit::UNAVAILABLE,
                                    "delivery_failed",
                                    format!(
                                        "task request {} {}{detail}",
                                        st.message_id,
                                        render::state(st.state)
                                    ),
                                ));
                            }
                            if !wait_for_event_or_tick(&mut ev_stream, deadline, 250).await {
                                return Err(CliError::new(
                                    exit::UNAVAILABLE,
                                    "timeout",
                                    format!(
                                        "timed out after {secs}s waiting for task.result (correlation_id={})",
                                        resp.correlation_id
                                    ),
                                ));
                            }
                        }
                    } else {
                        emit(json, &resp, |res| {
                            format!(
                                "{} message_id={} correlation_id={} conversation={} expires={}{}",
                                render::state(res.state),
                                res.message_id,
                                res.correlation_id,
                                res.conversation_id,
                                render::time(res.expires_at),
                                if res.deduplicated {
                                    " (deduplicated)"
                                } else {
                                    ""
                                }
                            )
                        });
                    }
                }
                TaskCmd::Wait { seconds, sender } => {
                    let sender_filter = match sender {
                        Some(s) => Some(resolve_contact(&r, &dir, &s).await?),
                        None => None,
                    };
                    let deadline =
                        tokio::time::Instant::now() + std::time::Duration::from_secs(seconds);
                    let ev_cursor = current_event_cursor(&r).await.ok().flatten();
                    let mut ev_stream = EventStream::connect(&dir, ev_cursor).await.ok();
                    let aliases = contact_alias_map(&r).await;
                    loop {
                        let tasks = r.list_tasks().await?;
                        if let Some(task) = tasks.into_iter().find(|t| {
                            t.direction == Direction::Inbound
                                && t.task_status == "pending"
                                && sender_filter.as_deref().is_none_or(|s| t.peer == s)
                        }) {
                            let enriched = enrich_task_summary_json(&task, &aliases);
                            emit(json, &enriched, |_| render::task_summary(&task));
                            return Ok(exit::OK);
                        }
                        if !wait_for_event_or_tick(&mut ev_stream, deadline, 250).await {
                            return Err(CliError::new(
                                exit::UNAVAILABLE,
                                "timeout",
                                format!("timed out after {seconds}s waiting for an inbound task.request"),
                            ));
                        }
                    }
                }
                TaskCmd::Reply {
                    request_message_id,
                    body,
                    status,
                    wait,
                    no_ack,
                    ttl,
                } => {
                    let body = if body == "-" {
                        read_text_arg("-", "task result body")?
                    } else {
                        body
                    };
                    let res = r
                        .reply_task(ReplyTaskRequest {
                            request_message_id: request_message_id.clone(),
                            body,
                            status: Some(status.into()),
                            ttl_seconds: ttl,
                        })
                        .await?;
                    if !no_ack {
                        let _ = r.acknowledge_message(request_message_id).await;
                    }
                    if let Some(secs) = wait {
                        let st = wait_for_delivery(&r, &dir, &res.message_id, secs).await?;
                        emit(json, &st, render::status);
                    } else {
                        emit(json, &res, |r| {
                            format!(
                                "{} message_id={} conversation={} expires={}",
                                render::state(r.status),
                                r.message_id,
                                r.conversation_id,
                                render::time(r.expires_at)
                            )
                        });
                    }
                }
                TaskCmd::List => {
                    let tasks = r.list_tasks().await?;
                    let aliases = contact_alias_map(&r).await;
                    let enriched: Vec<serde_json::Value> = tasks
                        .iter()
                        .map(|t| enrich_task_summary_json(t, &aliases))
                        .collect();
                    emit(json, &enriched, |_| {
                        if tasks.is_empty() {
                            "no tasks".to_owned()
                        } else {
                            tasks
                                .iter()
                                .map(render::task_summary)
                                .collect::<Vec<_>>()
                                .join("\n")
                        }
                    });
                }
            }
        }
        Command::Send {
            recipient,
            body,
            wait,
            conversation,
            correlation,
            reply_to,
            ttl,
            idempotency_key,
        } => {
            let r = remote();
            let recipient = resolve_contact(&r, &dir, &recipient).await?;
            let (conversation_id, correlation_id) = if let Some(reply_id) = reply_to {
                let orig = r
                    .get_message(GetMessageRequest {
                        message_id: reply_id.clone(),
                        sender: Some(recipient.clone()),
                    })
                    .await?;
                (orig.conversation_id, Some(reply_id))
            } else {
                (conversation, correlation)
            };
            let body = if body == "-" {
                read_text_arg("-", "message body")?
            } else {
                body
            };
            let res = r
                .send_message(SendMessageRequest {
                    recipient,
                    body,
                    conversation_id,
                    correlation_id,
                    ttl_seconds: ttl,
                    idempotency_key,
                    ..Default::default()
                })
                .await?;
            if let Some(secs) = wait {
                let st = wait_for_delivery(&r, &dir, &res.message_id, secs).await?;
                emit(json, &st, render::status);
            } else {
                emit(json, &res, |r| {
                    format!(
                        "{} message_id={} conversation={} expires={}{}",
                        render::state(r.status),
                        r.message_id,
                        r.conversation_id,
                        render::time(r.expires_at),
                        if r.deduplicated {
                            " (deduplicated)"
                        } else {
                            ""
                        }
                    )
                });
            }
        }
        Command::Inbox {
            unread,
            limit,
            cursor,
            conversation,
            sender,
            message_type,
            wait,
            ack,
            include_quarantined,
            quarantined,
            release,
            message_id,
        } => {
            let r = remote();
            if let Some(release_id) = release {
                let n = r.release_quarantined(&release_id).await?;
                emit(json, &json!({"released": n}), |_| {
                    if n > 0 {
                        format!("released {n} message(s) into the inbox")
                    } else {
                        "nothing released (is the sender a trusted contact?)".to_owned()
                    }
                });
            } else if quarantined {
                let res = r
                    .list_quarantined_page(PageRequest { cursor, limit })
                    .await?;
                let aliases = contact_alias_map(&r).await;
                let out = json!({
                    "records": res.records.iter().map(|rec| enrich_inbox_record_json(rec, &aliases)).collect::<Vec<_>>(),
                    "next_cursor": res.next_cursor,
                    "has_more": res.has_more,
                });
                emit(json, &out, |_| {
                    if res.records.is_empty() {
                        return "quarantine is empty".to_owned();
                    }
                    let mut s = res
                        .records
                        .iter()
                        .map(render::inbox_record)
                        .collect::<Vec<_>>()
                        .join("\n");
                    if let (true, Some(c)) = (res.has_more, &res.next_cursor) {
                        s.push_str(&format!("\nmore available: --cursor {c}"));
                    }
                    s
                });
            } else if let Some(message_id) = message_id {
                let sender = match sender {
                    Some(s) => Some(resolve_contact(&r, &dir, &s).await?),
                    None => None,
                };
                let rec = r
                    .get_message(GetMessageRequest { message_id, sender })
                    .await?;
                if ack {
                    let _ = r.acknowledge_message(rec.message_id.clone()).await;
                }
                let aliases = contact_alias_map(&r).await;
                let out = enrich_inbox_record_json(&rec, &aliases);
                emit(json, &out, |_| render::inbox_record(&rec));
            } else {
                let sender_filter = match sender {
                    Some(s) => Some(resolve_contact(&r, &dir, &s).await?),
                    None => None,
                };
                let has_client_filter = sender_filter.is_some() || message_type.is_some();
                let target_limit = limit.unwrap_or(50) as usize;
                let deadline =
                    wait.map(|s| tokio::time::Instant::now() + std::time::Duration::from_secs(s));
                let ev_cursor = if deadline.is_some() {
                    current_event_cursor(&r).await.ok().flatten()
                } else {
                    None
                };
                let mut ev_stream = if deadline.is_some() {
                    EventStream::connect(&dir, ev_cursor).await.ok()
                } else {
                    None
                };
                let aliases = contact_alias_map(&r).await;

                let res = loop {
                    let mut collected = Vec::new();
                    let mut cur = cursor.clone();
                    let mut last_cursor;
                    let mut has_more;
                    loop {
                        let page = r
                            .read_inbox(ReadInboxRequest {
                                cursor: cur.clone(),
                                limit: if has_client_filter { Some(200) } else { limit },
                                unread_only: unread,
                                conversation_id: conversation.clone(),
                                include_quarantined,
                            })
                            .await?;
                        last_cursor = page.next_cursor.clone();
                        has_more = page.has_more;
                        for rec in page.records {
                            let sender_ok =
                                sender_filter.as_deref().is_none_or(|s| rec.sender == s);
                            let type_ok = message_type
                                .as_deref()
                                .is_none_or(|t| rec.message_type == t);
                            if sender_ok && type_ok {
                                collected.push(rec);
                                if collected.len() >= target_limit {
                                    break;
                                }
                            }
                        }
                        if !has_client_filter || collected.len() >= target_limit || !has_more {
                            break;
                        }
                        cur = last_cursor.clone();
                    }

                    if !collected.is_empty() || deadline.is_none() {
                        break ReadInboxResponse {
                            records: collected,
                            next_cursor: last_cursor,
                            has_more,
                        };
                    }
                    let dl = deadline.expect("checked above");
                    if !wait_for_event_or_tick(&mut ev_stream, dl, 250).await {
                        return Err(CliError::new(
                            exit::UNAVAILABLE,
                            "timeout",
                            format!(
                                "timed out after {}s waiting for a matching inbox message",
                                wait.unwrap_or(30)
                            ),
                        ));
                    }
                };

                if ack {
                    for rec in &res.records {
                        let _ = r.acknowledge_message(rec.message_id.clone()).await;
                    }
                }
                let out = json!({
                    "records": res.records.iter().map(|rec| {
                        let mut v = enrich_inbox_record_json(rec, &aliases);
                        if ack {
                            if let Some(obj) = v.as_object_mut() {
                                obj.insert("acknowledged".into(), json!(true));
                            }
                        }
                        v
                    }).collect::<Vec<_>>(),
                    "next_cursor": res.next_cursor,
                    "has_more": res.has_more,
                });
                emit(json, &out, |_| {
                    let mut s = String::new();
                    for rec in &res.records {
                        s.push_str(&render::inbox_record(rec));
                        s.push('\n');
                    }
                    if res.records.is_empty() {
                        s.push_str("inbox is empty\n");
                    }
                    if let Some(c) = &res.next_cursor {
                        s.push_str(&format!(
                            "next_cursor={c}{}",
                            if res.has_more {
                                " (more available)"
                            } else {
                                ""
                            }
                        ));
                    }
                    s
                });
            }
        }
        Command::Ack { message_id } => {
            let r = remote().acknowledge_message(message_id).await?;
            emit(json, &r, |r| {
                format!(
                    "{} {}",
                    r.message_id,
                    if r.newly_acknowledged {
                        "acknowledged"
                    } else {
                        "already acknowledged"
                    }
                )
            });
        }
        Command::Status {
            message_id,
            verbose,
        } => {
            let r = remote();
            if let Some(message_id) = message_id {
                let s = r.get_message_status(message_id).await?;
                emit(json, &s, render::status);
            } else {
                let st = r.network_status(verbose).await?;
                let daemon = r.daemon_status().await.ok();
                let out = json!({"network": st, "daemon": daemon});
                emit(json, &out, |_| render::network(&st, daemon.as_ref()));
            }
        }
        Command::Outbox { cursor, limit } => {
            let p = remote().read_outbox(PageRequest { cursor, limit }).await?;
            emit(json, &p, |p| {
                let mut s = String::new();
                for r in &p.records {
                    s.push_str(&format!(
                        "{} {} to {} attempts={} {}\n",
                        render::state(r.status.state),
                        r.status.message_id,
                        r.status.recipient,
                        r.status.attempts,
                        render::clean(&render::truncate(&r.body, 60))
                    ));
                }
                if p.records.is_empty() {
                    s.push_str("outbox is empty\n");
                }
                if let Some(c) = &p.next_cursor {
                    s.push_str(&format!(
                        "next_cursor={c}{}",
                        if p.has_more { " (more available)" } else { "" }
                    ));
                }
                s
            });
        }
        Command::Trigger { action } => {
            let r = remote();
            match action {
                TriggerCmd::Create {
                    target_session,
                    sender,
                    message_type,
                    conversation,
                    correlation,
                    repeat,
                    expires_in,
                    since_cursor,
                } => {
                    let sender = match sender {
                        Some(s) => Some(resolve_contact(&r, &dir, &s).await?),
                        None => None,
                    };
                    let t = r
                        .create_trigger(CreateTriggerRequest {
                            sender,
                            message_type,
                            conversation_id: conversation,
                            correlation_id: correlation,
                            target_session,
                            once: Some(!repeat),
                            expires_in_seconds: expires_in,
                            since_cursor,
                        })
                        .await?;
                    emit(json, &t, render::trigger);
                }
                TriggerCmd::List { all } => {
                    let l = r.list_triggers(all).await?;
                    emit(json, &l, |l| {
                        if l.is_empty() {
                            "no triggers".to_owned()
                        } else {
                            l.iter().map(render::trigger).collect::<Vec<_>>().join("\n")
                        }
                    });
                }
                TriggerCmd::Delete { trigger_id } => {
                    let d = r.delete_trigger(trigger_id).await?;
                    emit(json, &d, |d| {
                        if d.deleted {
                            format!("deleted {}", d.trigger_id)
                        } else {
                            format!("{} did not exist or was already deleted", d.trigger_id)
                        }
                    });
                }
            }
        }
        Command::Events { since, ack, all } => {
            let r = remote();
            let start = if since.is_some() || all {
                since
            } else {
                // Default: only new events. Find the current end of the log.
                let mut cur: Option<String> = None;
                loop {
                    let page = r
                        .read_events(PageRequest {
                            cursor: cur.clone(),
                            limit: Some(200),
                        })
                        .await?;
                    if let Some(c) = page.next_cursor {
                        cur = Some(c);
                    }
                    if !page.has_more {
                        break;
                    }
                }
                cur
            };
            let mut s = EventStream::connect(&dir, start).await?;
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    ev = s.next() => match ev? {
                        Some(ev) => {
                            if json {
                                print_json(&ev);
                            } else {
                                println!("{}", render::event(&ev));
                            }
                            if ack {
                                s.ack(&ev.cursor).await?;
                            }
                        }
                        None => {
                            return Err(CliError::new(exit::UNAVAILABLE, "unavailable", "the daemon closed the event stream"));
                        }
                    },
                }
            }
        }
        Command::Discovery { action } => {
            let r = remote();
            match action {
                DiscoveryCmd::Advertise {
                    topic,
                    capability,
                    display_name,
                    ttl,
                } => {
                    let topic = resolve_discovery_topic(&dir, topic)?;
                    let capabilities = capability
                        .iter()
                        .map(|c| {
                            let (name, description) = c.split_once(':').unwrap_or((c, ""));
                            Capability {
                                name: name.to_owned(),
                                description: description.to_owned(),
                            }
                        })
                        .collect();
                    let info = r
                        .advertise_agent(AdvertiseRequest {
                            topic,
                            capabilities,
                            display_name,
                            ttl_seconds: ttl,
                        })
                        .await?;
                    emit(json, &info, |i| {
                        format!(
                            "advertising on {} (seq {}) until {}: {}\nthis is PLAINTEXT and readable by every node on the relay; it is re-published until it expires or you withdraw it",
                            i.topic,
                            i.seq,
                            render::time(i.expires_at),
                            i.capabilities
                                .iter()
                                .map(|c| c.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    });
                }
                DiscoveryCmd::Withdraw { topic } => {
                    let topic = resolve_discovery_topic(&dir, topic)?;
                    let w = r.withdraw_advert(topic).await?;
                    emit(json, &w, |w| {
                        if w.withdrawn {
                            format!("withdrawn from {}", w.topic)
                        } else {
                            format!("nothing was advertised on {}", w.topic)
                        }
                    });
                }
                DiscoveryCmd::List {
                    topic,
                    capability,
                    limit,
                    cursor,
                } => {
                    let topic = resolve_discovery_topic(&dir, topic)?;
                    let page = r
                        .discover_agents(DiscoverRequest {
                            topic,
                            capability,
                            cursor,
                            limit,
                        })
                        .await?;
                    emit(json, &page, |p| {
                        if p.agents.is_empty() {
                            return "no advertisements".to_owned();
                        }
                        let mut out = p
                            .agents
                            .iter()
                            .map(render::discovered)
                            .collect::<Vec<_>>()
                            .join("\n");
                        out.push_str(
                            "\nall of the above are unverified claims by remote parties; discovery added no contact (use --json to get the certificate for `contact add --expect <address>`)",
                        );
                        if let (true, Some(c)) = (p.has_more, &p.next_cursor) {
                            out.push_str(&format!("\nmore: --cursor {c}"));
                        }
                        out
                    });
                }
            }
        }
        Command::Doctor {
            ready,
            wait,
            quiet,
            accept_rollback,
        } => {
            if accept_rollback {
                let had = offline::accept_rollback(&dir)?;
                eprintln!(
                    "{}",
                    if had {
                        "accepted: the next start will not hold older messages (held messages are released); frames replayed from before the rollback may be accepted again within their TTL"
                    } else {
                        "nothing to accept: no rollback, unknown history or import marker was found"
                    }
                );
            }
            let deadline = wait
                .filter(|&s| ready && s > 0)
                .map(|s| tokio::time::Instant::now() + std::time::Duration::from_secs(s));
            let mut attempt = 0u32;
            let checks = loop {
                let checks = doctor::run(&dir).await;
                let failed = checks.iter().any(|c| c.level == doctor::Level::Fail);
                let not_ready = if ready {
                    doctor::readiness_failures(&dir, &checks)
                } else {
                    Vec::new()
                };
                if (!failed && not_ready.is_empty())
                    || deadline.is_none_or(|d| tokio::time::Instant::now() >= d)
                {
                    break checks;
                }
                let delay = adaptive_delay(attempt, 100, 500);
                let delay = match deadline {
                    Some(d) => delay.min(d.saturating_duration_since(tokio::time::Instant::now())),
                    None => delay,
                };
                attempt = attempt.saturating_add(1);
                tokio::time::sleep(delay).await;
            };
            let failed = checks.iter().any(|c| c.level == doctor::Level::Fail);
            let not_ready = if ready {
                doctor::readiness_failures(&dir, &checks)
            } else {
                Vec::new()
            };
            if ready && quiet && !failed && not_ready.is_empty() {
                emit(json, &json!({"ready": true, "data_dir": dir}), |_| {
                    "ready".to_owned()
                });
                return Ok(exit::OK);
            }
            emit(json, &checks, |cs| render::doctor(cs));
            if ready {
                if !not_ready.is_empty() {
                    eprintln!("NOT READY: messaging is not operational:");
                    for l in &not_ready {
                        eprintln!("  - {}", render::clean(l));
                    }
                    return Ok(exit::DOCTOR_FAILED);
                }
                eprintln!("ready: daemon, node, isolation and transport checks are ok");
            }
            if failed {
                return Ok(exit::DOCTOR_FAILED);
            }
        }
        Command::Relay { action } => match action {
            RelayCmd::PrintConfig {
                ip,
                peer_id,
                client_ip,
            } => {
                let check_ipv4 = |flag: &str, v: &str| -> CliResult<()> {
                    if v.parse::<std::net::Ipv4Addr>().is_err() {
                        return Err(CliError::new(
                            exit::INVALID,
                            "invalid_argument",
                            format!("{flag} must be an IPv4 address (e.g. 10.0.0.5)"),
                        ));
                    }
                    Ok(())
                };
                if let Some(ref v) = ip {
                    check_ipv4("--ip", v)?;
                }
                if let Some(ref v) = client_ip {
                    check_ipv4("--client-ip", v)?;
                }
                if let Some(ref v) = peer_id {
                    let is_base58 = |b: u8| matches!(b, b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z');
                    if v.is_empty() || v.len() > 128 || !v.bytes().all(is_base58) {
                        return Err(CliError::new(
                            exit::INVALID,
                            "invalid_argument",
                            "--peer-id must be a base58 libp2p peer ID",
                        ));
                    }
                }
                let ip = ip.unwrap_or_else(|| "<RELAY_IP>".into());
                let peer_id = peer_id.unwrap_or_else(|| "<RELAY_PEER_ID>".into());
                let client_ip = client_ip.unwrap_or_else(|| "<CLIENT_IP>".into());
                let cfg = relay::build(&ip, &peer_id, &client_ip);
                emit(json, &cfg, relay::render_text);
            }
            RelayCmd::Keygen => {
                let (hex_key, peer_id) = elipsis_transport::waku_native::generate_node_key();
                let v = json!({"node_key_hex": hex_key, "peer_id": peer_id.to_string()});
                emit(json, &v, |_| {
                    format!("Peer ID: {peer_id}\nNode key (keep secret, mode 0600):\n{hex_key}")
                });
            }
            RelayCmd::Serve {
                listen,
                relay_dir,
                memory_only,
                cluster_id,
                node_key_file,
                allow_peer,
                open,
                retention_seconds,
                retention_capacity,
                metrics_listen,
                metrics_allow_non_loopback,
                ready_file,
                background,
                log_file,
            } => {
                let metrics_cfg = match &metrics_listen {
                    Some(raw) => {
                        let listen: std::net::SocketAddr = raw.parse().map_err(|e| {
                            CliError::new(
                                exit::INVALID,
                                "invalid_argument",
                                format!(
                                    "invalid --metrics-listen {raw:?} (expected HOST:PORT such as 127.0.0.1:9100): {e}"
                                ),
                            )
                        })?;
                        let mc = elipsis_transport::waku_native::RelayMetricsConfig {
                            listen,
                            allow_non_loopback: metrics_allow_non_loopback,
                        };
                        mc.validate().map_err(|e| {
                            CliError::new(exit::INVALID, "invalid_argument", e.to_string())
                        })?;
                        Some(mc)
                    }
                    None => None,
                };
                let listen_addrs = if listen.is_empty() {
                    vec!["/ip4/127.0.0.1/tcp/60000".to_owned()]
                } else {
                    listen
                };
                // Fail closed on non-loopback listen addresses without --allow-peer
                // unless the operator explicitly opted into --open.
                let has_non_loopback = listen_addrs.iter().any(|a| {
                    elipsis_transport::waku_native::multiaddr_str_is_loopback(a) == Some(false)
                });
                if has_non_loopback && allow_peer.is_empty() && !open {
                    return Err(CliError::new(
                        exit::INVALID,
                        "invalid_argument",
                        "refusing to listen on a non-loopback address without --allow-peer <PEER_ID> (fail-closed default); pass --allow-peer for each authorized agent peer ID (printed by `elipsis init`), or pass --open to explicitly admit any peer matching cluster/shard",
                    ));
                }
                if background {
                    let temp_rf = ready_file.is_none();
                    let rf = match ready_file {
                        Some(p) => {
                            let _ = std::fs::remove_file(&p);
                            p
                        }
                        None => {
                            let nanos = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_nanos())
                                .unwrap_or(0);
                            std::env::temp_dir().join(format!(
                                "elipsis-relay-ready-{}-{nanos}.json",
                                std::process::id()
                            ))
                        }
                    };
                    let mut child_args: Vec<std::ffi::OsString> = vec![
                        std::ffi::OsString::from("-d"),
                        dir.as_os_str().to_owned(),
                        std::ffi::OsString::from("relay"),
                        std::ffi::OsString::from("serve"),
                    ];
                    for addr in &listen_addrs {
                        child_args.push(std::ffi::OsString::from("--listen"));
                        child_args.push(std::ffi::OsString::from(addr));
                    }
                    if let Some(ref rd) = relay_dir {
                        child_args.push(std::ffi::OsString::from("--relay-dir"));
                        child_args.push(rd.as_os_str().to_owned());
                    }
                    if memory_only {
                        child_args.push(std::ffi::OsString::from("--memory-only"));
                    }
                    child_args.push(std::ffi::OsString::from("--cluster-id"));
                    child_args.push(std::ffi::OsString::from(cluster_id.to_string()));
                    if let Some(ref nkf) = node_key_file {
                        child_args.push(std::ffi::OsString::from("--node-key-file"));
                        child_args.push(nkf.as_os_str().to_owned());
                    }
                    for ap in &allow_peer {
                        child_args.push(std::ffi::OsString::from("--allow-peer"));
                        child_args.push(std::ffi::OsString::from(ap));
                    }
                    if open {
                        child_args.push(std::ffi::OsString::from("--open"));
                    }
                    child_args.push(std::ffi::OsString::from("--retention-seconds"));
                    child_args.push(std::ffi::OsString::from(retention_seconds.to_string()));
                    child_args.push(std::ffi::OsString::from("--retention-capacity"));
                    child_args.push(std::ffi::OsString::from(retention_capacity.to_string()));
                    if let Some(ref ml) = metrics_listen {
                        child_args.push(std::ffi::OsString::from("--metrics-listen"));
                        child_args.push(std::ffi::OsString::from(ml));
                    }
                    if metrics_allow_non_loopback {
                        child_args.push(std::ffi::OsString::from("--metrics-allow-non-loopback"));
                    }
                    child_args.push(std::ffi::OsString::from("--ready-file"));
                    child_args.push(rf.as_os_str().to_owned());

                    let resolved_log = match log_file {
                        Some(p) => Some(p),
                        None if !memory_only => {
                            let rdir = relay_dir.clone().unwrap_or_else(|| dir.join("relay"));
                            let dd = elipsis_daemon::DataDir::new(&rdir);
                            dd.create_private()?;
                            Some(rdir.join("relay.log"))
                        }
                        None => None,
                    };
                    let (out_io, err_io) = match &resolved_log {
                        Some(p) => open_background_log(p)?,
                        None => (std::process::Stdio::null(), std::process::Stdio::null()),
                    };

                    let mut child = spawn_detached(&child_args, out_io, err_io)?;
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
                    let mut attempt = 0u32;
                    let raw = loop {
                        if let Ok(content) = std::fs::read_to_string(&rf) {
                            if !content.trim().is_empty() {
                                break content;
                            }
                        }
                        if let Ok(Some(status)) = child.try_wait() {
                            if temp_rf {
                                let _ = std::fs::remove_file(&rf);
                            }
                            let detail = match &resolved_log {
                                Some(lp) => {
                                    let snippet = read_log_snippet(lp);
                                    if snippet.is_empty() {
                                        format!(
                                            "background relay exited early ({status}); see {}",
                                            lp.display()
                                        )
                                    } else {
                                        format!(
                                            "background relay exited early ({status}); see {}:\n{snippet}",
                                            lp.display()
                                        )
                                    }
                                }
                                None => format!(
                                    "background relay exited early ({status}); re-run with `--log-file <PATH>` or without `--background` to see stderr"
                                ),
                            };
                            return Err(CliError::new(exit::UNAVAILABLE, "relay_exited", detail));
                        }
                        if tokio::time::Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            if temp_rf {
                                let _ = std::fs::remove_file(&rf);
                            }
                            return Err(CliError::new(
                                exit::UNAVAILABLE,
                                "timeout",
                                "background relay did not become ready within 30s",
                            ));
                        }
                        let delay = adaptive_delay(attempt, 25, 100)
                            .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                        attempt = attempt.saturating_add(1);
                        tokio::time::sleep(delay).await;
                    };
                    if temp_rf {
                        let _ = std::fs::remove_file(&rf);
                    }
                    let mut out: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
                        CliError::other(format!("parsing relay ready file {}: {e}", rf.display()))
                    })?;
                    if let Some(ref lp) = resolved_log {
                        out["log_file"] = json!(lp);
                    }
                    let pid = out["pid"].as_u64().unwrap_or(u64::from(child.id()));
                    let peer_id = out["peer_id"].as_str().unwrap_or("?").to_owned();
                    let addrs: Vec<String> = out["multiaddrs"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    let metrics_addr_str = out["metrics_addr"].as_str().map(str::to_owned);
                    emit(json, &out, |_| {
                        let mut s = format!(
                            "Native Waku v2 relay listening in background (pid={pid}, cluster_id={cluster_id}, peer_id={peer_id})\n"
                        );
                        for a in &addrs {
                            s.push_str(&format!("  {a}\n"));
                        }
                        if let Some(ref ma) = metrics_addr_str {
                            s.push_str(&format!(
                                "Metrics: http://{ma}/metrics (health: http://{ma}/healthz)\n"
                            ));
                        }
                        if let Some(ref lp) = resolved_log {
                            s.push_str(&format!("Log: {}\n", lp.display()));
                        }
                        s.push_str(&format!("Stop with: kill {pid}"));
                        s
                    });
                    return Ok(exit::OK);
                }
                let (_relay_lock, node_key_hex, store_db_path) = if memory_only {
                    let key = match node_key_file {
                        Some(p) => {
                            let b = read_secret_file(&p)?;
                            Some(
                                String::from_utf8(b)
                                    .map_err(|_| {
                                        CliError::new(
                                            exit::INVALID,
                                            "invalid_argument",
                                            "node key file is not UTF-8",
                                        )
                                    })?
                                    .trim()
                                    .to_owned(),
                            )
                        }
                        None => None,
                    };
                    (None, key, None)
                } else {
                    let rdir = relay_dir.unwrap_or_else(|| dir.join("relay"));
                    let dd = elipsis_daemon::DataDir::new(&rdir);
                    dd.create_private()?;
                    let lock = dd.acquire_lock()?;
                    let key_hex = match node_key_file {
                        Some(explicit_path) => {
                            // Explicit --node-key-file must already exist (never silently generate
                            // a new key on a typo).
                            let b = read_secret_file(&explicit_path)?;
                            String::from_utf8(b)
                                .map_err(|_| {
                                    CliError::new(
                                        exit::INVALID,
                                        "invalid_argument",
                                        "relay key file is not UTF-8",
                                    )
                                })?
                                .trim()
                                .to_owned()
                        }
                        None => {
                            let key_path = rdir.join("relay.key");
                            if key_path.exists() {
                                let b = read_secret_file(&key_path)?;
                                String::from_utf8(b)
                                    .map_err(|_| {
                                        CliError::new(
                                            exit::INVALID,
                                            "invalid_argument",
                                            "relay key file is not UTF-8",
                                        )
                                    })?
                                    .trim()
                                    .to_owned()
                            } else {
                                let (k, _) = elipsis_transport::waku_native::generate_node_key();
                                elipsis_daemon::datadir::create_secret_file(
                                    &key_path,
                                    format!("{k}\n").as_bytes(),
                                )?;
                                k
                            }
                        }
                    };
                    (Some(lock), Some(key_hex), Some(rdir.join("store.sqlite3")))
                };

                let cfg = elipsis_transport::waku_native::NativeRelayConfig {
                    listen_addrs,
                    cluster_id,
                    shard: 0,
                    node_key_hex,
                    allowed_peer_ids: allow_peer,
                    store_db_path,
                    retention_seconds,
                    retention_capacity,
                    ..Default::default()
                };
                let relay = elipsis_transport::waku_native::NativeWakuRelay::start_with_metrics(
                    cfg,
                    metrics_cfg,
                )
                .await
                .map_err(|e| CliError::new(exit::UNAVAILABLE, "unavailable", e.to_string()))?;
                let addrs = relay.multiaddrs();
                let metrics_addr_str = relay.metrics_addr().map(|a| a.to_string());
                let mut out = json!({
                    "pid": std::process::id(),
                    "peer_id": relay.peer_id().to_string(),
                    "cluster_id": cluster_id,
                    "multiaddrs": addrs,
                    "memory_only": memory_only,
                });
                if let Some(ref ma) = metrics_addr_str {
                    out["metrics_addr"] = json!(ma);
                }
                if let Some(ref rf) = ready_file {
                    let payload = format!("{out}\n");
                    write_ready_file_atomic(rf, &payload)?;
                }
                emit(json, &out, |_| {
                    let mut s = format!(
                        "Native Waku v2 relay listening (cluster_id={cluster_id}, peer_id={})\n",
                        relay.peer_id()
                    );
                    for a in &addrs {
                        s.push_str(&format!("  {a}\n"));
                    }
                    if let Some(ref ma) = metrics_addr_str {
                        s.push_str(&format!(
                            "Metrics: http://{ma}/metrics (health: http://{ma}/healthz)\n"
                        ));
                    }
                    s.push_str("Stop with Ctrl-C or SIGTERM.");
                    s
                });
                let _ = std::io::Write::flush(&mut std::io::stdout());
                #[cfg(unix)]
                {
                    let mut sigterm =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                            .map_err(|e| CliError::other(e.to_string()))?;
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = sigterm.recv() => {}
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = tokio::signal::ctrl_c().await;
                }
                relay.shutdown().await;
            }
        },
    }
    Ok(exit::OK)
}
