//! Human-readable rendering. Remote content is untrusted: control characters
//! (including terminal escape sequences) are neutralised before printing.

use elipsis_core::api::*;
use elipsis_core::envelope::MESSAGE_TYPE_TASK_RESULT;
use serde_json::Value;

use std::path::Path;

use elipsis_daemon::client::elipsis_command;

use crate::doctor::{Check, Level};

/// `elipsis --data-dir <dir> <rest>` (directory shell-quoted).
pub fn cmd(dir: &Path, rest: &str) -> String {
    elipsis_command(dir, rest)
}

/// Make corrective hints in an error message fit the command line: they name the
/// real data directory and the CLI command (the engine and MCP wording stays
/// tool-oriented, so it is translated here, not in `elipsis_core`).
pub fn present_error(dir: &Path, msg: &str) -> String {
    let contact_add = format!("`{}`", cmd(dir, "contact add @<file> --expect <address>"));
    if msg.contains("recipient is not a known contact") {
        return format!(
            "Recipient is not a known contact. Add their public certificate with {contact_add}."
        );
    }
    let cfg_path = dir.join("elipsis.toml");
    let mut out = msg
        .replace(
            "import it with add_contact",
            &format!("import it with {contact_add}"),
        )
        .replace("`elipsis serve`", &format!("`{}`", cmd(dir, "serve")))
        .replace("`elipsis init`", &format!("`{}`", cmd(dir, "init")))
        .replace(
            "`elipsis contact trust ",
            &format!("`{} ", cmd(dir, "contact trust")),
        )
        .replace("pass `sender`", "pass `--sender`");
    if out.contains("expected_address") && !out.contains("--expect") {
        out = out.replace("expected_address", "--expect");
    }
    if out.contains("triggers are disabled by host policy") {
        out.push_str(&format!(
            " (set `policy.auto_trigger = true` and `triggers.allowed_sessions = [...]` in {}, then restart `{}`)",
            cfg_path.display(),
            cmd(dir, "serve")
        ));
    } else if out.contains("not an allowed trigger target_session") {
        out.push_str(&format!(
            " (add it to `triggers.allowed_sessions` in {}, then restart `{}`)",
            cfg_path.display(),
            cmd(dir, "serve")
        ));
    }
    out
}

/// Replace control characters (except newline and tab) so remote text cannot
/// drive the terminal.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

pub fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_owned()
    } else {
        let mut t: String = s.chars().take(n).collect();
        t.push_str("...");
        t
    }
}

/// `YYYY-MM-DD HH:MM:SS UTC` for unix milliseconds.
pub fn time(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // civil from days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn state(s: DeliveryState) -> &'static str {
    match s {
        DeliveryState::Queued => "queued",
        DeliveryState::Sent => "sent",
        DeliveryState::Delivered => "delivered",
        DeliveryState::Failed => "failed",
        DeliveryState::Expired => "expired",
    }
}

pub fn trust(t: Trust) -> &'static str {
    match t {
        Trust::Trusted => "trusted",
        Trust::Untrusted => "untrusted",
        Trust::Blocked => "blocked",
        Trust::Unknown => "unknown",
    }
}

pub fn contact_line(c: &ContactInfo) -> String {
    format!(
        "{} {}{}{}{}{}",
        c.address,
        trust(c.trust),
        if c.revoked { " (REVOKED)" } else { "" },
        c.alias
            .as_deref()
            .map(|a| format!(" alias={}", clean(a)))
            .unwrap_or_default(),
        if c.trust_changed {
            "\ntrust changed: untrusted -> trusted (certificate matched the address you gave with --expect)"
        } else {
            ""
        },
        c.warning
            .as_deref()
            .map(|w| format!("\nwarning: {}", clean(w)))
            .unwrap_or_default()
    )
}

pub fn contact_line_for(dir: &Path, c: &ContactInfo) -> String {
    let mut rendered = contact_line(c);
    if c.warning.is_some() {
        rendered = present_error(dir, &rendered);
    }
    rendered
}

pub fn inbox_record(r: &InboxRecord) -> String {
    let mut meta = Vec::new();
    if let Some(conv) = &r.conversation_id {
        meta.push(format!("conv={}", clean(conv)));
    }
    if let Some(corr) = &r.correlation_id {
        meta.push(format!("corr={}", clean(corr)));
    }
    let meta_str = if meta.is_empty() {
        String::new()
    } else {
        format!(" {}", meta.join(" "))
    };
    let body_display = if r.message_type == MESSAGE_TYPE_TASK_RESULT {
        let (st, text) = parse_task_result_body(&r.body);
        match st {
            Some(s) => format!("[{}] {}", s.as_str(), clean(&text)),
            None => clean(&text),
        }
    } else {
        clean(&r.body)
    };
    format!(
        "{} from {} [{}] {} [{}]{}{}{}\n    {}",
        clean(&r.message_id),
        clean(&r.sender),
        trust(r.sender_trust),
        clean(&r.message_type),
        time(r.received_at),
        meta_str,
        if r.acknowledged { " (acked)" } else { "" },
        if r.quarantined { " (QUARANTINED)" } else { "" },
        body_display.replace('\n', "\n    ")
    )
}

pub fn status(s: &MessageStatus) -> String {
    let mut out = format!(
        "{}  message_id={} to {} attempts={}",
        state(s.state),
        s.message_id,
        s.recipient,
        s.attempts
    );
    if let Some(t) = s.sent_at {
        out.push_str(&format!("\n  sent at {}", time(t)));
    }
    if let Some(t) = s.delivered_at {
        out.push_str(&format!(
            "\n  delivered (authenticated receipt) at {}",
            time(t)
        ));
    }
    if let Some(t) = s.next_attempt_at {
        out.push_str(&format!("\n  next attempt {}", time(t)));
    }
    out.push_str(&format!("\n  expires {}", time(s.expires_at)));
    if let Some(e) = &s.last_error {
        out.push_str(&format!("\n  last error: {}", clean(e)));
    }
    out
}

pub fn trigger_state(s: TriggerState) -> &'static str {
    match s {
        TriggerState::Active => "active",
        TriggerState::Consumed => "consumed",
        TriggerState::Expired => "expired",
        TriggerState::Deleted => "deleted",
    }
}

pub fn trigger(t: &TriggerInfo) -> String {
    let mut filters = Vec::new();
    for (k, v) in [
        ("sender", &t.sender),
        ("type", &t.message_type),
        ("conversation", &t.conversation_id),
        ("correlation", &t.correlation_id),
    ] {
        if let Some(v) = v {
            filters.push(format!("{k}={}", clean(v)));
        }
    }
    let filter_suffix = if filters.is_empty() {
        String::new()
    } else {
        format!(" {}", filters.join(" "))
    };
    format!(
        "{} {} session={} once={} matches={} expires={}{}",
        t.trigger_id,
        trigger_state(t.state),
        clean(&t.target_session),
        t.once,
        t.match_count,
        time(t.expires_at),
        filter_suffix
    )
}

pub fn event(e: &EventRecord) -> String {
    format!(
        "{} {} cursor={} message={}{}{}",
        e.event_id,
        match e.event_type {
            EventType::MessageReceived => "message.received",
            EventType::TriggerMatched => "trigger.matched",
        },
        e.cursor,
        e.message_id,
        e.trigger_id
            .as_deref()
            .map(|t| format!(" trigger={t}"))
            .unwrap_or_default(),
        e.target_session
            .as_deref()
            .map(|t| format!(" session={}", clean(t)))
            .unwrap_or_default()
    )
}

pub fn network(st: &NetworkStatus, daemon: Option<&Value>) -> String {
    let mut s = format!(
        "mode: {}\nready: {}\nconnected peers: {}\n",
        st.mode, st.ready, st.connected_peers
    );
    match &st.isolation_violation {
        Some(v) => s.push_str(&format!("ISOLATION VIOLATION: {}\n", clean(v))),
        None if !st.isolation_audited => s.push_str("isolation: not audited (public mode)\n"),
        None => s.push_str("isolation: ok (peer allowlist audited)\n"),
    }
    let q = &st.queue;
    s.push_str(&format!(
        "queue: outbox queued={} sent-unacked={}, inbox unread={} quarantined={}, events unacked={}, active triggers={}\n",
        q.outbox_queued, q.outbox_sent_unacked, q.inbox_unread, q.inbox_quarantined, q.events_unacked, q.active_triggers
    ));
    if let Some(t) = st.last_live_poll_at {
        s.push_str(&format!("last live poll: {}\n", time(t)));
    }
    if let Some(t) = st.last_history_sync_at {
        s.push_str(&format!("last history sync: {}\n", time(t)));
    }
    if !st.detail.is_empty() {
        s.push_str(&format!("detail: {}\n", clean(&st.detail)));
    }
    if let Some(p) = &st.peers {
        for peer in p {
            s.push_str(&format!("peer: {}\n", clean(peer)));
        }
    }
    if let Some(d) = daemon {
        s.push_str(&format!(
            "daemon: version {} uptime {}s\n",
            d["version"].as_str().unwrap_or("?"),
            d["uptime_s"].as_u64().unwrap_or(0)
        ));
        let w = &d["webhook"];
        if w["enabled"] == Value::Bool(true) {
            s.push_str(&format!(
                "webhook: delivered={} retries={} parked={}{}\n",
                w["delivered"],
                w["retries"],
                w["parked"],
                w["last_error"]
                    .as_str()
                    .map(|e| format!(" last_error={}", clean(e)))
                    .unwrap_or_default()
            ));
        } else {
            s.push_str("webhook: disabled\n");
        }
    }
    s
}

pub fn doctor(checks: &[Check]) -> String {
    let mut s = String::new();
    for c in checks {
        let tag = match c.level {
            Level::Ok => "ok  ",
            Level::Warn => "warn",
            Level::Fail => "FAIL",
            Level::Skip => "skip",
        };
        s.push_str(&format!("[{tag}] {}: {}\n", c.name, clean(&c.detail)));
        if !c.fix.is_empty() && c.level != Level::Ok {
            s.push_str(&format!("       -> {}\n", c.fix));
        }
    }
    let fails = checks.iter().filter(|c| c.level == Level::Fail).count();
    let warns = checks.iter().filter(|c| c.level == Level::Warn).count();
    s.push_str(&format!("{fails} failing, {warns} warning(s)"));
    s
}

/// One discovery candidate. Every remote-controlled field is neutralised and
/// truncated: it is an untrusted claim, never an instruction.
pub fn discovered(a: &DiscoveredAgent) -> String {
    let mut out = format!(
        "{} [{}]",
        a.address,
        if a.is_contact {
            trust(a.trust)
        } else {
            "not a contact"
        }
    );
    if let Some(n) = &a.display_name {
        out.push_str(&format!(" claims name {:?}", truncate(&clean(n), 64)));
    }
    out.push_str(&format!("\n    expires {}", time(a.expires_at)));
    for c in &a.capabilities {
        out.push_str(&format!(
            "\n    claims capability {}{}",
            truncate(&clean(&c.name), 64).replace(['\n', '\r'], " "),
            if c.description.is_empty() {
                String::new()
            } else {
                format!(
                    ": {}",
                    truncate(&clean(&c.description), 256).replace(['\n', '\r'], " ")
                )
            }
        ));
    }
    out
}

pub fn room(r: &RoomInfo) -> String {
    let members = if r.members.is_empty() {
        "(none)".to_owned()
    } else {
        r.members.join(", ")
    };
    format!(
        "{} name={:?} members=[{}] created={}",
        clean(&r.room_id),
        clean(&r.name),
        clean(&members),
        time(r.created_at)
    )
}

pub fn conversation_entry(e: &ConversationEntry) -> String {
    let dir = match e.direction {
        Direction::Inbound => "in ",
        Direction::Outbound => "out",
    };
    let st = e
        .state
        .map(|s| format!(" [{}]", state(s)))
        .unwrap_or_default();
    let corr = e
        .correlation_id
        .as_deref()
        .map(|c| format!(" corr={}", clean(c)))
        .unwrap_or_default();
    format!(
        "{dir} {} peer={} {} [{}]{st}{corr}\n    {}",
        clean(&e.message_id),
        clean(&e.peer),
        clean(&e.message_type),
        time(e.created_at),
        clean(&e.body).replace('\n', "\n    ")
    )
}

pub fn task_summary(t: &TaskSummary) -> String {
    let dir = match t.direction {
        Direction::Inbound => "in ",
        Direction::Outbound => "out",
    };
    let delivery = t
        .request_delivery_state
        .map(|s| format!(" delivery={}", state(s)))
        .unwrap_or_default();
    let mut out = format!(
        "{dir} {} status={} corr={} peer={}{delivery} [{}]\n    request: {}",
        clean(&t.request_message_id),
        clean(&t.task_status),
        clean(&t.correlation_id),
        clean(&t.peer),
        time(t.request_created_at),
        clean(&t.request_body).replace('\n', "\n             ")
    );
    if let Some(res_body) = &t.result_body {
        let rid = t.result_message_id.as_deref().unwrap_or("?");
        out.push_str(&format!(
            "\n    result ({}): {}",
            clean(rid),
            clean(res_body).replace('\n', "\n             ")
        ));
    }
    out
}

#[cfg(test)]
mod hint_tests {
    use super::*;

    #[test]
    fn unknown_recipient_becomes_the_cli_command_with_the_real_directory() {
        let m = present_error(
            Path::new("/home/a b/.elipsis"),
            "recipient is not a known contact; add_contact first",
        );
        assert_eq!(
            m,
            "Recipient is not a known contact. Add their public certificate with `elipsis --data-dir '/home/a b/.elipsis' contact add @<file> --expect <address>`."
        );
    }

    #[test]
    fn expired_key_hint_names_the_cli_command() {
        let m = present_error(
            Path::new("/d"),
            "the recipient's certificate has no usable encryption subkey (all expired or revoked); ask them for a fresh certificate and import it with add_contact",
        );
        assert!(
            m.ends_with(
                "import it with `elipsis --data-dir /d contact add @<file> --expect <address>`"
            ),
            "{m}"
        );
    }

    #[test]
    fn bare_serve_hint_gets_the_data_dir_and_other_text_is_unchanged() {
        assert_eq!(
            present_error(
                Path::new("/d"),
                "daemon down; start it with `elipsis serve`"
            ),
            "daemon down; start it with `elipsis --data-dir /d serve`"
        );
        assert_eq!(
            present_error(Path::new("/d"), "something else"),
            "something else"
        );
    }

    #[test]
    fn shell_quoting_handles_spaces_and_single_quotes() {
        assert_eq!(
            cmd(Path::new("/x/y"), "serve"),
            "elipsis --data-dir /x/y serve"
        );
        assert_eq!(
            cmd(Path::new("/x/it's"), "serve"),
            "elipsis --data-dir '/x/it'\\''s' serve"
        );
    }

    #[test]
    fn present_error_rewrites_trigger_and_flag_hints() {
        let m = present_error(Path::new("/d"), "triggers are disabled by host policy");
        assert!(
            m.contains("policy.auto_trigger = true") && m.contains("/d/elipsis.toml"),
            "{m}"
        );
        let m = present_error(Path::new("/d"), "pass `sender` to choose one");
        assert!(m.contains("pass `--sender`"), "{m}");
        let m = present_error(Path::new("/d"), "trusted requires expected_address");
        assert!(
            m.contains("--expect") && !m.contains("expected_address"),
            "{m}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(audited: bool, violation: Option<&str>) -> NetworkStatus {
        NetworkStatus {
            mode: if audited { "private" } else { "public" }.into(),
            ready: true,
            isolation_audited: audited,
            isolation_violation: violation.map(str::to_owned),
            ..Default::default()
        }
    }

    #[test]
    fn network_status_isolation_line_per_mode() {
        let audited_ok = network(&st(true, None), None);
        assert!(
            audited_ok.contains("isolation: ok (peer allowlist audited)\n"),
            "{audited_ok}"
        );
        let plain_public = network(&st(false, None), None);
        assert!(
            plain_public.contains("isolation: not audited (public mode)\n"),
            "{plain_public}"
        );
        assert!(!plain_public.contains("isolation: ok"));
        // audited public mode is distinguishable from plain public without --json
        let mut audited_public = st(true, None);
        audited_public.mode = "public".into();
        let line = network(&audited_public, None);
        assert!(line.contains("mode: public"), "{line}");
        assert!(
            line.contains("isolation: ok (peer allowlist audited)"),
            "{line}"
        );
        assert!(!line.contains("not audited"));
        let violated = network(&st(true, Some("bad peer")), None);
        assert!(violated.contains("ISOLATION VIOLATION: bad peer"));
    }

    #[test]
    fn network_status_json_exposes_isolation_audited() {
        let v = serde_json::to_value(st(false, None)).unwrap();
        assert_eq!(v["isolation_audited"], false);
        let v = serde_json::to_value(st(true, None)).unwrap();
        assert_eq!(v["isolation_audited"], true);
        // a status from a daemon that predates the field reads as not audited
        let mut old = serde_json::to_value(st(true, None)).unwrap();
        old.as_object_mut().unwrap().remove("isolation_audited");
        let back: NetworkStatus = serde_json::from_value(old).unwrap();
        assert!(!back.isolation_audited);
    }
}
