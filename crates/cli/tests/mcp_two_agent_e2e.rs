//! End-to-end zero-Docker MCP host & two-agent dogfood integration test.
//!
//! Spins up a pure-Rust native Waku v2 relay (`elipsis relay serve --memory-only`),
//! two real `elipsis serve` daemons (Agent A and Agent B), two live `elipsis mcp`
//! stdio processes speaking raw newline-delimited JSON-RPC 2.0 MCP frames, an
//! `elipsis events` Unix-socket consumer, a local loopback signed webhook receiver,
//! and B's loopback Streamable HTTP MCP endpoint.

mod common;

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::*;
use elipsis_daemon::webhook::{
    verify_signature, HEADER_EVENT_ID, HEADER_SIGNATURE, HEADER_TIMESTAMP, SIGNATURE_TOLERANCE_S,
};
use elipsis_daemon::DaemonConfig;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(30);

/// Ensures a spawned `std::process::Child` is terminated if the test exits early.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().expect("child present").id()
    }

    fn wait(&mut self) -> std::process::ExitStatus {
        self.child
            .take()
            .expect("child present")
            .wait()
            .expect("wait child")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Raw newline-delimited JSON-RPC 2.0 client over `elipsis mcp` stdio.
struct RawMcpStdio {
    child: tokio::process::Child,
    stdin: Option<tokio::process::ChildStdin>,
    lines: tokio::io::Lines<TokioBufReader<tokio::process::ChildStdout>>,
    next_id: u64,
    pending_notifications: VecDeque<Value>,
}

impl RawMcpStdio {
    async fn spawn(data_dir: &Path, stderr_log: &Path) -> Self {
        let stderr_file = std::fs::File::create(stderr_log).expect("create mcp stderr log");
        let mut child = tokio::process::Command::new(BIN)
            .arg("--data-dir")
            .arg(data_dir)
            .arg("mcp")
            .env_remove("ELIPSIS_HOME")
            .env_remove("RUST_LOG")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr_file)
            .kill_on_drop(true)
            .spawn()
            .expect("spawn elipsis mcp");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("mcp stdout");
        let lines = TokioBufReader::new(stdout).lines();
        Self {
            child,
            stdin,
            lines,
            next_id: 1,
            pending_notifications: VecDeque::new(),
        }
    }

    async fn send_frame(&mut self, frame: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        let mut line = serde_json::to_string(frame).expect("serialize frame");
        line.push('\n');
        stdin.write_all(line.as_bytes()).await.expect("write stdin");
        stdin.flush().await.expect("flush stdin");
    }

    async fn recv_frame(&mut self, dur: Duration) -> Value {
        let line = timeout(dur, self.lines.next_line())
            .await
            .expect("timed out waiting for MCP stdout frame")
            .expect("read MCP stdout")
            .expect("MCP stdout closed unexpectedly");
        let frame: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("non-JSON line on MCP stdout ({e}): {line:?}"));
        assert_eq!(frame["jsonrpc"], "2.0", "not a JSON-RPC 2.0 frame: {frame}");
        frame
    }

    async fn notify(&mut self, method: &str, params: Option<Value>) {
        let mut frame = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(p) = params {
            frame["params"] = p;
        }
        self.send_frame(&frame).await;
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.send_frame(&frame).await;
        let deadline = Instant::now() + WAIT;
        loop {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .expect("timed out waiting for MCP response");
            let msg = self.recv_frame(rem).await;
            if msg.get("id").is_none() && msg.get("method").is_some() {
                self.pending_notifications.push_back(msg);
                continue;
            }
            if msg["id"].as_u64() == Some(id) {
                assert!(
                    msg.get("error").is_none(),
                    "MCP protocol error for {method}: {msg}"
                );
                return msg["result"].clone();
            }
            panic!("unexpected response id while waiting for {id}: {msg}");
        }
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let res = self
            .request(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments,
                }),
            )
            .await;
        assert_ne!(
            res["isError"],
            json!(true),
            "MCP tool {name} returned error: {res}"
        );
        res["structuredContent"].clone()
    }

    async fn read_resource_json(&mut self, uri: &str) -> Value {
        let res = self.request("resources/read", json!({ "uri": uri })).await;
        let text = res["contents"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("missing text content for {uri}: {res}"));
        serde_json::from_str(text).expect("resource JSON")
    }

    async fn wait_for_notification(&mut self, method: &str, dur: Duration) -> Value {
        if let Some(pos) = self
            .pending_notifications
            .iter()
            .position(|n| n["method"].as_str() == Some(method))
        {
            return self.pending_notifications.remove(pos).unwrap();
        }
        let deadline = Instant::now() + dur;
        loop {
            let rem = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| panic!("timed out waiting for MCP notification {method}"));
            let msg = self.recv_frame(rem).await;
            if msg["method"].as_str() == Some(method) {
                return msg;
            }
            self.pending_notifications.push_back(msg);
        }
    }

    async fn close(mut self) {
        self.stdin = None;
        let status = timeout(Duration::from_secs(5), self.child.wait())
            .await
            .expect("elipsis mcp did not exit on stdin EOF")
            .expect("wait elipsis mcp");
        assert!(status.success(), "elipsis mcp exited with {status}");
    }
}

#[derive(Debug)]
struct CapturedWebhook {
    event_id: String,
    timestamp: String,
    signature: String,
    body: Vec<u8>,
}

/// Minimal loopback HTTP/1.1 receiver for signed Elipsis webhooks.
async fn start_webhook_receiver(
    secret: Vec<u8>,
) -> (
    SocketAddr,
    mpsc::UnboundedReceiver<CapturedWebhook>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook listener");
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let tx = tx.clone();
            let secret = secret.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        }
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]);
                let mut headers = HashMap::new();
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                    }
                }
                let content_len: usize = headers
                    .get("content-length")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let body = buf[header_end..header_end + content_len].to_vec();
                let event_id = headers
                    .get(&HEADER_EVENT_ID.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default();
                let timestamp = headers
                    .get(&HEADER_TIMESTAMP.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default();
                let signature = headers
                    .get(&HEADER_SIGNATURE.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default();

                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
                    .unwrap_or(0);
                let ok = verify_signature(
                    &secret,
                    &timestamp,
                    &body,
                    &signature,
                    now,
                    SIGNATURE_TOLERANCE_S,
                )
                .is_ok();
                let resp = if ok {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .as_slice()
                } else {
                    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized"
                        .as_slice()
                };
                let _ = stream.write_all(resp).await;
                let _ = stream.shutdown().await;
                if ok {
                    let _ = tx.send(CapturedWebhook {
                        event_id,
                        timestamp,
                        signature,
                        body,
                    });
                }
            });
        }
    });

    (addr, rx, handle)
}

/// Extract a JSON-RPC message from either an `application/json` or `text/event-stream` HTTP body.
fn parse_mcp_http_response(content_type: &str, body: &str) -> Value {
    if content_type.contains("text/event-stream") {
        for line in body.lines() {
            if let Some(data) = line.strip_prefix("data:") {
                let trimmed = data.trim();
                if !trimmed.is_empty() {
                    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
                        return v;
                    }
                }
            }
        }
        panic!("no JSON data line in SSE response: {body:?}");
    }
    serde_json::from_str(body.trim())
        .unwrap_or_else(|e| panic!("invalid JSON HTTP MCP body ({e}): {body:?}"))
}

#[tokio::test]
async fn mcp_two_agent_stdio_events_webhook_and_http_end_to_end() {
    let t = tempfile::tempdir().unwrap();

    // 1. Start standalone pure-Rust native Waku v2 relay (--memory-only).
    let mut relay_child = Command::new(BIN)
        .args([
            "--json",
            "relay",
            "serve",
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--memory-only",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn elipsis relay serve");

    let mut relay_stdout = BufReader::new(relay_child.stdout.take().unwrap());
    let mut first_line = String::new();
    relay_stdout
        .read_line(&mut first_line)
        .expect("read relay startup JSON");
    let relay_info: Value = serde_json::from_str(first_line.trim()).expect("valid relay JSON");
    let relay_maddr = relay_info["multiaddrs"][0]
        .as_str()
        .expect("relay multiaddr")
        .to_owned();
    assert!(
        relay_maddr.starts_with("/ip4/127.0.0.1/tcp/") && relay_maddr.contains("/p2p/16Uiu2HA"),
        "unexpected relay multiaddr: {relay_maddr}"
    );
    let mut relay = ChildGuard::new(relay_child);

    // 2. Start local loopback webhook receiver for B.
    let webhook_secret = b"elipsis-e2e-webhook-secret-0123456789abcdef".to_vec();
    let (webhook_addr, mut webhook_rx, webhook_task) =
        start_webhook_receiver(webhook_secret.clone()).await;

    // 3. Initialize Agents A and B against the native relay.
    let a = t.path().join("a");
    let b = t.path().join("b");
    let (a_init, b_init) = {
        let a = a.clone();
        let b = b.clone();
        let maddr = relay_maddr.clone();
        tokio::task::spawn_blocking(move || {
            let ia = json_ok(&a, &["init", "--peer", &maddr]);
            let ib = json_ok(&b, &["init", "--peer", &maddr]);
            (ia, ib)
        })
        .await
        .unwrap()
    };
    assert_eq!(a_init["backend"], "native");
    assert_eq!(b_init["backend"], "native");
    let expected_addr_a = a_init["address"].as_str().unwrap().to_owned();
    let expected_addr_b = b_init["address"].as_str().unwrap().to_owned();

    // Configure B: auto_trigger, allowed_sessions = ["claude-b"], [mcp_http] on ephemeral port,
    // and signed [webhook] targeting our loopback receiver.
    write_file(
        &b,
        "webhook.secret",
        std::str::from_utf8(&webhook_secret).unwrap(),
    );
    let b_toml_path = b.join("elipsis.toml");
    let b_toml = std::fs::read_to_string(&b_toml_path).unwrap();
    let b_toml = b_toml
        .replace("auto_trigger = false", "auto_trigger = true")
        .replace(
            "allowed_sessions = []",
            "allowed_sessions = [\"claude-b\"]",
        )
        .replace(
            "[mcp_http]\nenabled = false\nbind = \"127.0.0.1:8650\"",
            "[mcp_http]\nenabled = true\nbind = \"127.0.0.1:0\"",
        )
        .replace(
            "[webhook]\nenabled = false\nurl = \"\"\nsecret_file = \"\"",
            &format!(
                "[webhook]\nenabled = true\nurl = \"http://{webhook_addr}/hook\"\nsecret_file = \"webhook.secret\""
            ),
        );
    std::fs::write(&b_toml_path, b_toml).unwrap();
    let parsed_b_cfg = DaemonConfig::load(&b_toml_path).expect("valid modified B elipsis.toml");
    assert!(parsed_b_cfg.policy.auto_trigger);
    assert_eq!(parsed_b_cfg.triggers.allowed_sessions, vec!["claude-b"]);
    assert!(parsed_b_cfg.mcp_http.enabled);
    assert!(parsed_b_cfg.webhook.enabled);

    // 4. Start `elipsis serve` for both A and B and wait via `doctor --ready --wait 30`.
    let mut serve_a = ChildGuard::new(
        Command::new(BIN)
            .arg("--data-dir")
            .arg(&a)
            .arg("serve")
            .env_remove("ELIPSIS_HOME")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve A"),
    );
    let mut serve_b = ChildGuard::new(
        Command::new(BIN)
            .arg("--data-dir")
            .arg(&b)
            .arg("serve")
            .env_remove("ELIPSIS_HOME")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn serve B"),
    );

    {
        let a = a.clone();
        let b = b.clone();
        tokio::task::spawn_blocking(move || {
            let da = elipsis(&a, &["doctor", "--ready", "--wait", "30"]);
            assert_eq!(
                da.status.code(),
                Some(0),
                "A doctor failed:\n{}\n{}",
                stdout(&da),
                stderr(&da)
            );
            let db = elipsis(&b, &["doctor", "--ready", "--wait", "30"]);
            assert_eq!(
                db.status.code(),
                Some(0),
                "B doctor failed:\n{}\n{}",
                stdout(&db),
                stderr(&db)
            );
        })
        .await
        .unwrap();
    }

    // 5. Spawn TWO live `elipsis mcp` stdio processes speaking raw JSON-RPC 2.0.
    let stderr_a_path = t.path().join("mcp-a.stderr.log");
    let stderr_b_path = t.path().join("mcp-b.stderr.log");
    let mut mcp_a = RawMcpStdio::spawn(&a, &stderr_a_path).await;
    let mut mcp_b = RawMcpStdio::spawn(&b, &stderr_b_path).await;

    // 5a. Verify MCP `initialize` (2026-07-28 offered on A, 2025-11-25 on B) + `notifications/initialized`.
    let init_res_a = mcp_a
        .request(
            "initialize",
            json!({
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "agent-a-host", "version": "0.1.0" }
            }),
        )
        .await;
    // Per rmcp 3.11.0 (docs/mcp-api.md §2), `initialize` offering 2026-07-28 negotiates
    // the newest handshake-era version (2025-11-25); true 2026-07-28 uses `server/discover`.
    assert_eq!(
        init_res_a["protocolVersion"], "2025-11-25",
        "unexpected A protocolVersion: {init_res_a}"
    );
    assert_eq!(init_res_a["serverInfo"]["name"], "elipsis");
    mcp_a.notify("notifications/initialized", None).await;

    let init_res_b = mcp_b
        .request(
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "agent-b-host", "version": "0.1.0" }
            }),
        )
        .await;
    assert_eq!(
        init_res_b["protocolVersion"], "2025-11-25",
        "unexpected B protocolVersion: {init_res_b}"
    );
    assert_eq!(init_res_b["serverInfo"]["name"], "elipsis");
    mcp_b.notify("notifications/initialized", None).await;

    // 5b. Verify `tools/list`, `resources/list`, and `resources/templates/list` on both A and B.
    for (label, client) in [("A", &mut mcp_a), ("B", &mut mcp_b)] {
        let tools = client.request("tools/list", json!({})).await;
        let tool_names: Vec<&str> = tools["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(tool_names.len(), 21, "{label} tools: {tool_names:?}");
        for required in [
            "get_identity",
            "add_contact",
            "send_message",
            "read_inbox",
            "get_message",
            "acknowledge_message",
            "get_message_status",
            "create_trigger",
            "create_room",
            "list_rooms",
            "send_room_message",
            "read_room",
            "delegate_task",
            "reply_task",
        ] {
            assert!(
                tool_names.contains(&required),
                "{label} missing tool {required}: {tool_names:?}"
            );
        }

        let resources = client.request("resources/list", json!({})).await;
        let res_uris: Vec<&str> = resources["resources"]
            .as_array()
            .expect("resources array")
            .iter()
            .filter_map(|r| r["uri"].as_str())
            .collect();
        for required in [
            "elipsis://identity",
            "elipsis://inbox",
            "elipsis://outbox",
            "elipsis://triggers",
        ] {
            assert!(
                res_uris.contains(&required),
                "{label} missing resource {required}: {res_uris:?}"
            );
        }

        let templates = client.request("resources/templates/list", json!({})).await;
        let tmpl_uris: Vec<&str> = templates["resourceTemplates"]
            .as_array()
            .expect("resourceTemplates array")
            .iter()
            .filter_map(|r| r["uriTemplate"].as_str())
            .collect();
        assert!(
            tmpl_uris.contains(&"elipsis://conversations/{id}{?cursor,limit}"),
            "{label} missing conversation template: {tmpl_uris:?}"
        );
    }

    // 6. Call `get_identity` and `add_contact` with `expected_address` on both A and B via MCP.
    let id_a = mcp_a.call_tool("get_identity", json!({})).await;
    let id_b = mcp_b.call_tool("get_identity", json!({})).await;
    let addr_a = id_a["agent_id"].as_str().unwrap().to_owned();
    let cert_a = id_a["contact_record"].as_str().unwrap().to_owned();
    let addr_b = id_b["agent_id"].as_str().unwrap().to_owned();
    let cert_b = id_b["contact_record"].as_str().unwrap().to_owned();
    assert_eq!(addr_a, expected_addr_a);
    assert_eq!(addr_b, expected_addr_b);

    let add_b_on_a = mcp_a
        .call_tool(
            "add_contact",
            json!({
                "contact_record": cert_b,
                "expected_address": addr_b,
                "alias": "agent-b"
            }),
        )
        .await;
    assert_eq!(add_b_on_a["trust"], "trusted");

    let add_a_on_b = mcp_b
        .call_tool(
            "add_contact",
            json!({
                "contact_record": cert_a,
                "expected_address": addr_a,
                "alias": "agent-a"
            }),
        )
        .await;
    assert_eq!(add_a_on_b["trust"], "trusted");

    // 7. On B: subscribe to `elipsis://inbox` via `resources/subscribe`, create one-shot trigger
    //    matching A targeting `"claude-b"`, and spawn `elipsis events` in parallel.
    let _sub_res = mcp_b
        .request("resources/subscribe", json!({ "uri": "elipsis://inbox" }))
        .await;

    let trig = mcp_b
        .call_tool(
            "create_trigger",
            json!({
                "sender": addr_a,
                "target_session": "claude-b",
                "once": true
            }),
        )
        .await;
    let trig_id = trig["trigger_id"].as_str().unwrap().to_owned();
    assert_eq!(trig["target_session"], "claude-b");
    assert_eq!(trig["once"], true);
    assert_eq!(trig["state"], "active");

    let mut events_child = tokio::process::Command::new(BIN)
        .args([
            "--data-dir",
            b.to_str().unwrap(),
            "--json",
            "events",
            "--all",
        ])
        .env_remove("ELIPSIS_HOME")
        .env_remove("RUST_LOG")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn elipsis events on B");
    let mut events_lines =
        TokioBufReader::new(events_child.stdout.take().expect("events stdout")).lines();

    // Give GossipSub mesh and event socket subscription a brief moment to settle.
    tokio::time::sleep(Duration::from_millis(700)).await;

    // 8. On A: send message to B via MCP `send_message`.
    let body_a_to_b = "hello from agent A via MCP stdio";
    let sent_a = mcp_a
        .call_tool(
            "send_message",
            json!({
                "recipient": addr_b,
                "body": body_a_to_b
            }),
        )
        .await;
    let mid1 = sent_a["message_id"].as_str().unwrap().to_owned();
    let conv_id = sent_a["conversation_id"].as_str().unwrap().to_owned();
    assert!(!mid1.is_empty());
    assert!(!conv_id.is_empty());

    // 9a. Assert B's MCP stdio receives `notifications/resources/updated` for `elipsis://inbox`.
    let notif = mcp_b
        .wait_for_notification("notifications/resources/updated", WAIT)
        .await;
    assert_eq!(
        notif["params"]["uri"], "elipsis://inbox",
        "unexpected resource notification: {notif}"
    );

    // 9b. Assert B's `elipsis events` stream receives `trigger.matched` targeting `"claude-b"`.
    let matched_event = timeout(WAIT, async {
        loop {
            let line = events_lines
                .next_line()
                .await
                .expect("read events stdout")
                .expect("events stream closed early");
            let ev: Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("invalid JSON from elipsis events ({e}): {line:?}"));
            if ev["event_type"] == "trigger.matched" {
                return ev;
            }
        }
    })
    .await
    .expect("timed out waiting for trigger.matched on elipsis events");
    assert_eq!(matched_event["target_session"], "claude-b");
    assert_eq!(matched_event["message_id"], mid1.as_str());
    assert_eq!(matched_event["trigger_id"], trig_id.as_str());
    assert!(
        matched_event.get("body").is_none(),
        "event must not carry plaintext body: {matched_event}"
    );

    // 9c. Assert B's local webhook endpoint received a signed HTTP POST.
    let hook = timeout(WAIT, webhook_rx.recv())
        .await
        .expect("timed out waiting for signed webhook POST")
        .expect("webhook channel closed");
    assert!(
        hook.signature.starts_with("v1="),
        "unexpected webhook signature header: {}",
        hook.signature
    );
    assert!(
        hook.timestamp.parse::<i64>().is_ok(),
        "unexpected webhook timestamp header: {}",
        hook.timestamp
    );
    assert!(!hook.event_id.is_empty(), "missing X-Elipsis-Event-Id");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    verify_signature(
        &webhook_secret,
        &hook.timestamp,
        &hook.body,
        &hook.signature,
        now,
        SIGNATURE_TOLERANCE_S,
    )
    .expect("webhook HMAC signature verification failed");
    let hook_json: Value = serde_json::from_slice(&hook.body).expect("webhook JSON body");
    assert_eq!(hook_json["event_type"], "trigger.matched");
    assert_eq!(hook_json["target_session"], "claude-b");
    assert_eq!(hook_json["message_id"], mid1.as_str());
    assert_eq!(hook_json["trigger_id"], trig_id.as_str());
    assert_eq!(hook_json["event_id"], hook.event_id.as_str());

    // 9d. B reads inbox via `read_inbox`, fetches via `get_message`, acknowledges via
    //     `acknowledge_message`, and replies with `conversation_id` + `correlation_id`.
    let inbox_b = mcp_b
        .call_tool("read_inbox", json!({ "unread_only": true }))
        .await;
    let records_b = inbox_b["records"].as_array().expect("records array");
    assert!(
        records_b
            .iter()
            .any(|r| r["message_id"] == mid1.as_str() && r["body"] == body_a_to_b),
        "B read_inbox missing {mid1}: {inbox_b}"
    );

    let msg_b = mcp_b
        .call_tool("get_message", json!({ "message_id": mid1 }))
        .await;
    assert_eq!(msg_b["message_id"], mid1.as_str());
    assert_eq!(msg_b["sender"], addr_a.as_str());
    assert_eq!(msg_b["body"], body_a_to_b);
    assert_eq!(msg_b["conversation_id"], conv_id.as_str());
    assert_eq!(msg_b["acknowledged"], false);

    let ack_b = mcp_b
        .call_tool("acknowledge_message", json!({ "message_id": mid1 }))
        .await;
    assert_eq!(ack_b["message_id"], mid1.as_str());
    assert_eq!(ack_b["newly_acknowledged"], true);

    let body_b_to_a = "reply from agent B via MCP stdio";
    let reply_b = mcp_b
        .call_tool(
            "send_message",
            json!({
                "recipient": addr_a,
                "body": body_b_to_a,
                "conversation_id": conv_id,
                "correlation_id": mid1
            }),
        )
        .await;
    let mid2 = reply_b["message_id"].as_str().unwrap().to_owned();
    assert_eq!(reply_b["conversation_id"], conv_id.as_str());

    // A observes `delivered` for mid1 via `get_message_status`.
    let start_status = Instant::now();
    loop {
        let st = mcp_a
            .call_tool("get_message_status", json!({ "message_id": mid1 }))
            .await;
        if st["state"] == "delivered" {
            break;
        }
        assert!(
            start_status.elapsed() < WAIT,
            "A never observed delivered for {mid1}: {st}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // A reads `elipsis://conversations/{conv_id}` via MCP `resources/read` until both
    // outbound `mid1` and inbound `mid2` appear.
    let conv_uri = format!("elipsis://conversations/{conv_id}");
    let start_conv = Instant::now();
    let conv_doc = loop {
        let doc = mcp_a.read_resource_json(&conv_uri).await;
        if let Some(entries) = doc["entries"].as_array() {
            if entries.iter().any(|e| e["message_id"] == mid2.as_str()) {
                break doc;
            }
        }
        assert!(
            start_conv.elapsed() < WAIT,
            "A conversation resource {conv_uri} never received reply {mid2}: {doc}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    };
    let entries = conv_doc["entries"].as_array().expect("entries array");
    assert_eq!(conv_doc["conversation_id"], conv_id.as_str());
    assert!(
        entries.iter().any(|e| e["message_id"] == mid1.as_str()
            && e["direction"] == "outbound"
            && e["body"] == body_a_to_b),
        "conversation missing outbound mid1: {conv_doc}"
    );
    assert!(
        entries.iter().any(|e| e["message_id"] == mid2.as_str()
            && e["direction"] == "inbound"
            && e["body"] == body_b_to_a
            && e["correlation_id"] == mid1.as_str()),
        "conversation missing inbound reply mid2: {conv_doc}"
    );

    // 10. Verify loopback Streamable HTTP MCP endpoint on B:
    //     rejects missing/wrong bearer token (401), accepts valid token for initialize + get_identity.
    let status_b = {
        let b = b.clone();
        tokio::task::spawn_blocking(move || json_ok(&b, &["status"]))
            .await
            .unwrap()
    };
    assert_eq!(status_b["daemon"]["mcp_http"]["enabled"], true);
    let http_addr = status_b["daemon"]["mcp_http"]["addr"]
        .as_str()
        .expect("mcp_http addr");
    let mcp_url = format!("http://{http_addr}/mcp");
    let token_b = std::fs::read_to_string(b.join("mcp-http.token"))
        .expect("read mcp-http.token")
        .trim()
        .to_owned();
    let http = reqwest::Client::builder().no_proxy().build().unwrap();

    let init_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "http-mcp-test", "version": "0.1.0" }
        }
    });
    let init_payload_str = serde_json::to_string(&init_payload).unwrap();

    // Missing Authorization -> 401
    let resp_missing = http
        .post(&mcp_url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(init_payload_str.clone())
        .send()
        .await
        .expect("POST without auth");
    assert_eq!(resp_missing.status().as_u16(), 401);
    assert_eq!(
        resp_missing
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );

    // Wrong Authorization -> 401
    let resp_wrong = http
        .post(&mcp_url)
        .header("Authorization", "Bearer wrong-token-0123456789abcdef")
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(init_payload_str.clone())
        .send()
        .await
        .expect("POST with wrong auth");
    assert_eq!(resp_wrong.status().as_u16(), 401);

    // Valid Authorization -> initialize (200)
    let resp_init = http
        .post(&mcp_url)
        .header("Authorization", format!("Bearer {token_b}"))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body(init_payload_str)
        .send()
        .await
        .expect("POST initialize with valid auth");
    assert_eq!(resp_init.status().as_u16(), 200);
    let session_id = resp_init
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id header")
        .to_owned();
    let init_ct = resp_init
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let init_body = resp_init.text().await.unwrap();
    let init_rpc = parse_mcp_http_response(&init_ct, &init_body);
    assert_eq!(init_rpc["result"]["protocolVersion"], "2025-11-25");

    // notifications/initialized
    let resp_notified = http
        .post(&mcp_url)
        .header("Authorization", format!("Bearer {token_b}"))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Session-Id", &session_id)
        .header("MCP-Protocol-Version", "2025-11-25")
        .body(
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .unwrap(),
        )
        .send()
        .await
        .expect("POST notifications/initialized");
    assert!(
        resp_notified.status().is_success(),
        "notifications/initialized HTTP status: {}",
        resp_notified.status()
    );

    // tools/call get_identity
    let resp_id = http
        .post(&mcp_url)
        .header("Authorization", format!("Bearer {token_b}"))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .header("Mcp-Session-Id", &session_id)
        .header("MCP-Protocol-Version", "2025-11-25")
        .body(
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "get_identity",
                    "arguments": {}
                }
            }))
            .unwrap(),
        )
        .send()
        .await
        .expect("POST tools/call get_identity");
    assert_eq!(resp_id.status().as_u16(), 200);
    let id_ct = resp_id
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let id_body = resp_id.text().await.unwrap();
    let id_rpc = parse_mcp_http_response(&id_ct, &id_body);
    assert_eq!(
        id_rpc["result"]["structuredContent"]["agent_id"],
        addr_b.as_str(),
        "HTTP MCP get_identity mismatch: {id_rpc}"
    );

    // 11. Clean shutdown of MCP stdio clients, events stream, daemons, webhook, and relay.
    mcp_a.close().await;
    mcp_b.close().await;
    let _ = events_child.start_kill();
    let _ = events_child.wait().await;
    webhook_task.abort();

    {
        let a = a.clone();
        let b = b.clone();
        tokio::task::spawn_blocking(move || {
            ok(&a, &["stop"]);
            ok(&b, &["stop"]);
        })
        .await
        .unwrap();
    }
    assert!(serve_a.wait().success());
    assert!(serve_b.wait().success());
    kill_term(relay.pid());
    assert!(relay.wait().success());
}
