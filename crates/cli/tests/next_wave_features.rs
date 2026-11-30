//! End-to-end integration tests for Part 4 (Next-Wave Product Features):
//! 1. Contact invite URIs (`elipsis://contact/...`) + deterministic verification codes (`--verify-code`)
//! 2. Multi-agent (3-agent: A, B, C) pairwise-encrypted rooms (`room create/list/add-member/remove-member/send --wait/read`)
//! 3. First-class task delegation (`task send --wait-result`, `task reply`, `task list`)
//! 4. Additive MCP tools (`create_room`, `list_rooms`, `send_room_message`, `read_room`, `delegate_task`, `reply_task`)
//!
//! Runs over a real in-test `elipsis relay serve --memory-only` and real `elipsis serve` daemons (zero Docker).

mod common;

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use common::*;
use serde_json::{json, Value};

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            kill_term(c.id());
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_relay() -> (ChildGuard, String) {
    let mut relay = Command::new(BIN)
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
    let mut reader = BufReader::new(relay.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).expect("read relay json");
    let v: Value = serde_json::from_str(line.trim()).expect("relay json");
    let maddr = v["multiaddrs"][0].as_str().expect("multiaddr").to_owned();
    (ChildGuard::new(relay), maddr)
}

fn spawn_daemon(dir: &Path) -> ChildGuard {
    let child = Command::new(BIN)
        .arg("--data-dir")
        .arg(dir)
        .arg("serve")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn elipsis serve");
    ChildGuard::new(child)
}

fn wait_ready(dir: &Path) {
    let out = elipsis(dir, &["doctor", "--ready", "--wait", "25"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "doctor --ready failed for {}:\n{}\n{}",
        dir.display(),
        stdout(&out),
        stderr(&out)
    );
}

#[tokio::test]
async fn next_wave_invite_rooms_tasks_and_mcp_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let (_relay, relay_maddr) = spawn_relay();

    // Initialize 4 agents: A, B, C (for 3-agent room + tasks) and D (untrusted test).
    let dir_a = tmp.path().join("a");
    let dir_b = tmp.path().join("b");
    let dir_c = tmp.path().join("c");
    let dir_d = tmp.path().join("d");
    for d in [&dir_a, &dir_b, &dir_c, &dir_d] {
        json_ok(d, &["init", "--peer", &relay_maddr]);
    }

    // Start daemons for A, B, C (D stays offline; only its invite is used for untrusted tests).
    let mut daemon_a = spawn_daemon(&dir_a);
    let mut daemon_b = spawn_daemon(&dir_b);
    let mut daemon_c = spawn_daemon(&dir_c);
    wait_ready(&dir_a);
    wait_ready(&dir_b);
    wait_ready(&dir_c);

    // ------------------------------------------------------------------
    // 1. Feature A: Invite URIs & deterministic verification codes
    // ------------------------------------------------------------------
    let id_a = json_ok(&dir_a, &["identity", "show"]);
    let id_b = json_ok(&dir_b, &["identity", "show"]);
    let id_c = json_ok(&dir_c, &["identity", "show"]);
    let id_d = json_ok(&dir_d, &["identity", "show"]);

    let addr_a = id_a["agent_id"].as_str().unwrap().to_owned();
    let addr_b = id_b["agent_id"].as_str().unwrap().to_owned();
    let addr_c = id_c["agent_id"].as_str().unwrap().to_owned();
    let addr_d = id_d["agent_id"].as_str().unwrap().to_owned();

    let invite_a = id_a["invite_uri"].as_str().unwrap().to_owned();
    let invite_b = id_b["invite_uri"].as_str().unwrap().to_owned();
    let invite_c = id_c["invite_uri"].as_str().unwrap().to_owned();
    let invite_d = id_d["invite_uri"].as_str().unwrap().to_owned();

    let code_a = id_a["verification_code"].as_str().unwrap().to_owned();
    let code_b = id_b["verification_code"].as_str().unwrap().to_owned();
    let code_c = id_c["verification_code"].as_str().unwrap().to_owned();
    let code_d = id_d["verification_code"].as_str().unwrap().to_owned();

    assert!(invite_a.starts_with(&format!("elipsis://contact/{addr_a}?cert=")));
    assert_eq!(code_a.len(), 14);

    // `identity show --invite` human output prints invite URI and verification code.
    let human_invite = ok(&dir_b, &["identity", "show", "--invite"]);
    assert!(human_invite.contains(&invite_b), "{human_invite}");
    assert!(human_invite.contains(&code_b), "{human_invite}");

    // Mismatched --verify-code must fail with exit 4 and NOT add the contact.
    let wrong_code = if code_b == "0000-0000-0000" {
        "1111-1111-1111"
    } else {
        "0000-0000-0000"
    };
    let bad_code = elipsis(
        &dir_a,
        &["contact", "add", &invite_b, "--verify-code", wrong_code],
    );
    assert_eq!(
        bad_code.status.code(),
        Some(4),
        "expected exit 4 on code mismatch, got {:?}: {}",
        bad_code.status.code(),
        stderr(&bad_code)
    );
    assert_eq!(
        json_ok(&dir_a, &["contact", "list"])
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Tampered invite URI (claim B's address with C's cert) must fail with exit 4.
    let cert_c = id_c["contact_record"].as_str().unwrap();
    let tampered = elipsis_core::invite::encode_invite_uri(&addr_b, cert_c);
    let bad_tamper = elipsis(
        &dir_a,
        &["contact", "add", &tampered, "--verify-code", &code_b],
    );
    assert_eq!(bad_tamper.status.code(), Some(4), "{}", stderr(&bad_tamper));

    // Adding an invite URI WITHOUT --expect or --verify-code adds as Untrusted (fail closed)
    // and prints verification code + `contact trust` next step.
    let untrusted_out = ok(&dir_a, &["contact", "add", &invite_d, "--alias", "dave"]);
    assert!(untrusted_out.contains(&addr_d), "{untrusted_out}");
    assert!(untrusted_out.contains("untrusted"), "{untrusted_out}");
    assert!(untrusted_out.contains(&code_d), "{untrusted_out}");
    assert!(untrusted_out.contains("contact trust"), "{untrusted_out}");

    // Adding with matching --verify-code (case-insensitive, without dashes) marks Trusted!
    let lower_b = code_b.replace('-', "").to_ascii_lowercase();
    let added_b = json_ok(
        &dir_a,
        &[
            "contact",
            "add",
            &invite_b,
            "--verify-code",
            &lower_b,
            "--alias",
            "bob",
        ],
    );
    assert_eq!(added_b["trust"], "trusted");
    assert_eq!(added_b["address"], addr_b);

    // Finish mutual trusted contacts among A, B, C via invite URIs + verify codes.
    let added_c = json_ok(
        &dir_a,
        &[
            "contact",
            "add",
            &invite_c,
            "--verify-code",
            &code_c,
            "--alias",
            "carol",
        ],
    );
    assert_eq!(added_c["trust"], "trusted");
    assert_eq!(added_c["address"], addr_c);

    json_ok(
        &dir_b,
        &[
            "contact",
            "add",
            &invite_a,
            "--verify-code",
            &code_a,
            "--alias",
            "alice",
        ],
    );
    json_ok(
        &dir_b,
        &[
            "contact",
            "add",
            &invite_c,
            "--verify-code",
            &code_c,
            "--alias",
            "carol",
        ],
    );
    json_ok(
        &dir_c,
        &[
            "contact",
            "add",
            &invite_a,
            "--verify-code",
            &code_a,
            "--alias",
            "alice",
        ],
    );
    json_ok(
        &dir_c,
        &[
            "contact",
            "add",
            &invite_b,
            "--verify-code",
            &code_b,
            "--alias",
            "bob",
        ],
    );

    // ------------------------------------------------------------------
    // 2. Feature B: 3-Agent Pairwise-Encrypted Rooms
    // ------------------------------------------------------------------
    // Create room on A with Bob + untrusted Dave first to verify fail-closed send.
    let room_a = json_ok(
        &dir_a,
        &[
            "room",
            "create",
            "Ops Council",
            "--id",
            "ops-council",
            "--member",
            "bob",
            "--member",
            "dave",
        ],
    );
    assert_eq!(room_a["room_id"], "ops-council");
    assert_eq!(room_a["members"].as_array().unwrap().len(), 2);

    // Sending while untrusted Dave is a member MUST fail closed (exit 6 policy_denied).
    let denied = elipsis(&dir_a, &["room", "send", "ops-council", "should not send"]);
    assert_eq!(
        denied.status.code(),
        Some(6),
        "expected exit 6 for untrusted room member: {}",
        stderr(&denied)
    );

    // Remove Dave and add Carol using aliases.
    let after_rm = json_ok(&dir_a, &["room", "remove-member", "ops-council", "dave"]);
    assert_eq!(after_rm["members"].as_array().unwrap().len(), 1);
    let after_add = json_ok(&dir_a, &["room", "add-member", "ops-council", "carol"]);
    assert_eq!(after_add["members"].as_array().unwrap().len(), 2);

    // List rooms on A.
    let rooms_a = json_ok(&dir_a, &["room", "list"]);
    assert_eq!(rooms_a.as_array().unwrap().len(), 1);
    assert_eq!(rooms_a[0]["room_id"], "ops-council");

    // Also create matching local room on B (with members alice, carol) so B can reply.
    json_ok(
        &dir_b,
        &[
            "room",
            "create",
            "Ops Council",
            "--id",
            "ops-council",
            "--member",
            "alice",
            "--member",
            "carol",
        ],
    );

    // A sends to ops-council with --wait 25 -> waits for BOTH B and C receipts!
    let sent_room = json_ok(
        &dir_a,
        &[
            "room",
            "send",
            "ops-council",
            "hello team from alice",
            "--wait",
            "25",
        ],
    );
    assert_eq!(sent_room["conversation_id"], "room:ops-council");
    let deliveries = sent_room["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 2);
    for d in deliveries {
        assert_eq!(d["status"], "delivered", "expected delivered: {d}");
    }

    // Both B and C read the room timeline (C hasn't even created the room locally yet!).
    let read_b = json_ok(&dir_b, &["room", "read", "ops-council"]);
    assert_eq!(read_b["entries"].as_array().unwrap().len(), 1);
    assert_eq!(read_b["entries"][0]["body"], "hello team from alice");
    assert_eq!(read_b["entries"][0]["message_type"], "room.message");

    let read_c = json_ok(&dir_c, &["room", "read", "ops-council"]);
    assert_eq!(read_c["entries"].as_array().unwrap().len(), 1);
    assert_eq!(read_c["entries"][0]["body"], "hello team from alice");

    // B replies to the room -> A and C both receive it in the same room timeline!
    let sent_b = json_ok(
        &dir_b,
        &[
            "room",
            "send",
            "ops-council",
            "roger from bob",
            "--wait",
            "25",
        ],
    );
    assert_eq!(sent_b["deliveries"].as_array().unwrap().len(), 2);

    let read_c2 = json_ok(&dir_c, &["room", "read", "ops-council"]);
    let bodies_c: Vec<&str> = read_c2["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["body"].as_str().unwrap())
        .collect();
    assert!(bodies_c.contains(&"hello team from alice"), "{bodies_c:?}");
    assert!(bodies_c.contains(&"roger from bob"), "{bodies_c:?}");

    // ------------------------------------------------------------------
    // 3. Feature D: First-Class Task Delegation (`task send/reply/list`)
    // ------------------------------------------------------------------
    // Timeout test first: send with --wait-result 1 and no reply -> exit 3.
    let timeout_out = elipsis(
        &dir_a,
        &[
            "task",
            "send",
            "carol",
            "no-reply task",
            "--wait-result",
            "1",
        ],
    );
    assert_eq!(
        timeout_out.status.code(),
        Some(3),
        "expected exit 3 on --wait-result timeout: {}",
        stderr(&timeout_out)
    );

    // Concurrent `task send --wait-result 25` on A while Bob replies via `task reply`!
    let dir_a_bg = dir_a.clone();
    let wait_handle = std::thread::spawn(move || {
        json_ok(
            &dir_a_bg,
            &[
                "task",
                "send",
                "bob",
                "check disk space",
                "--wait-result",
                "25",
            ],
        )
    });

    // Poll Bob's inbox until `task.request` arrives, then run `elipsis task reply`.
    let mut task_req_id = None;
    for _ in 0..100 {
        let inbox = json_ok(&dir_b, &["inbox"]);
        if let Some(rec) = inbox["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["message_type"] == "task.request" && r["body"] == "check disk space")
        {
            task_req_id = Some(rec["message_id"].as_str().unwrap().to_owned());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let task_req_id = task_req_id.expect("Bob should receive task.request");
    json_ok(
        &dir_b,
        &[
            "task",
            "reply",
            &task_req_id,
            "42 GiB free",
            "--status",
            "ok",
        ],
    );

    let wait_result = wait_handle.join().expect("task send --wait-result thread");
    assert_eq!(wait_result["status"], "ok", "{wait_result}");
    assert_eq!(wait_result["body"], "42 GiB free", "{wait_result}");
    assert_eq!(wait_result["sender"], addr_b);

    // `task list` on A shows the correlated completed task.
    let tasks_a = json_ok(&dir_a, &["task", "list"]);
    let found = tasks_a
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["request_body"] == "check disk space")
        .expect("task in A's task list");
    assert_eq!(found["task_status"], "ok");
    assert_eq!(found["result_body"], "42 GiB free");

    // ------------------------------------------------------------------
    // 4. MCP Tool Calls (`create_room`, `list_rooms`, `send_room_message`,
    //    `read_room`, `delegate_task`, `reply_task`)
    // ------------------------------------------------------------------
    let mcp_a = mcp_client(&dir_a, &[]).await.expect("mcp client A");
    let mcp_b = mcp_client(&dir_b, &[]).await.expect("mcp client B");

    let tools = mcp_a.list_all_tools().await.unwrap();
    assert_eq!(tools.len(), 21);

    let mcp_id_a = structured(&call(&mcp_a, "get_identity", json!({})).await);
    assert_eq!(mcp_id_a["invite_uri"], invite_a);
    assert_eq!(mcp_id_a["verification_code"], code_a);

    // Create a room via MCP and list it.
    let mcp_room = structured(
        &call(
            &mcp_a,
            "create_room",
            json!({
                "name": "MCP Room",
                "room_id": "mcp-room",
                "members": [addr_b]
            }),
        )
        .await,
    );
    assert_eq!(mcp_room["room_id"], "mcp-room");

    let mcp_rooms = structured(&call(&mcp_a, "list_rooms", json!({})).await);
    assert!(
        mcp_rooms["rooms"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["room_id"] == "mcp-room"),
        "{mcp_rooms}"
    );

    // Send a room message via MCP and verify B reads it via MCP `read_room`.
    let mcp_room_send = structured(
        &call(
            &mcp_a,
            "send_room_message",
            json!({
                "room_id": "mcp-room",
                "body": "hello from mcp room"
            }),
        )
        .await,
    );
    assert_eq!(mcp_room_send["deliveries"].as_array().unwrap().len(), 1);

    let mut b_saw_mcp_room = false;
    for _ in 0..100 {
        let page = structured(&call(&mcp_b, "read_room", json!({"room_id": "mcp-room"})).await);
        if page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["body"] == "hello from mcp room")
        {
            b_saw_mcp_room = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        b_saw_mcp_room,
        "B should see MCP room message via read_room"
    );

    // Delegate a task via MCP `delegate_task` and reply via MCP `reply_task` with status="error".
    let mcp_task = structured(
        &call(
            &mcp_a,
            "delegate_task",
            json!({
                "recipient": addr_b,
                "body": "run flaky job"
            }),
        )
        .await,
    );
    let mcp_corr = mcp_task["correlation_id"].as_str().unwrap().to_owned();

    let mut b_mcp_req_id = None;
    for _ in 0..100 {
        let inbox = structured(&call(&mcp_b, "read_inbox", json!({})).await);
        if let Some(rec) = inbox["records"].as_array().unwrap().iter().find(|r| {
            r["message_type"] == "task.request" && r["correlation_id"] == mcp_corr.as_str()
        }) {
            b_mcp_req_id = Some(rec["message_id"].as_str().unwrap().to_owned());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let b_mcp_req_id = b_mcp_req_id.expect("B should receive MCP delegate_task");

    structured(
        &call(
            &mcp_b,
            "reply_task",
            json!({
                "request_message_id": b_mcp_req_id,
                "body": "dependency missing",
                "status": "error"
            }),
        )
        .await,
    );

    let mut a_saw_error_result = false;
    for _ in 0..100 {
        let inbox = structured(&call(&mcp_a, "read_inbox", json!({})).await);
        if let Some(rec) = inbox["records"].as_array().unwrap().iter().find(|r| {
            r["message_type"] == "task.result" && r["correlation_id"] == mcp_corr.as_str()
        }) {
            let (st, text) =
                elipsis_core::api::parse_task_result_body(rec["body"].as_str().unwrap());
            assert_eq!(st, Some(elipsis_core::api::TaskStatus::Error));
            assert_eq!(text, "dependency missing");
            a_saw_error_result = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(a_saw_error_result, "A should receive MCP reply_task result");

    let _ = mcp_a.cancel().await;
    let _ = mcp_b.cancel().await;
    daemon_a.stop();
    daemon_b.stop();
    daemon_c.stop();
}

#[test]
fn new_room_and_task_subcommands_have_help() {
    let t = tempfile::tempdir().unwrap();
    let cmds: &[&[&str]] = &[
        &["room"],
        &["room", "create"],
        &["room", "list"],
        &["room", "add-member"],
        &["room", "remove-member"],
        &["room", "send"],
        &["room", "read"],
        &["task"],
        &["task", "send"],
        &["task", "reply"],
        &["task", "list"],
    ];
    for c in cmds {
        let mut a: Vec<&str> = c.to_vec();
        a.push("--help");
        let o = elipsis(t.path(), &a);
        assert!(o.status.success(), "{c:?} --help failed: {}", stderr(&o));
    }
}
