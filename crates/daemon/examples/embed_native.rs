//! Pure-Rust native embedding example (zero daemon processes, zero Docker).
//!
//! Starts an in-process [`NativeWakuRelay`] and two [`EmbeddedAgent`] instances
//! (Alice & Bob), exchanges contact invite URIs verified by their deterministic
//! verification codes, creates a pairwise-encrypted room, sends a room message,
//! delegates a task (`task.request` -> `task.result`), and prints verified
//! results.
//!
//! Run with:
//! `cargo run -p elipsis-daemon --example embed_native --locked`

use std::time::Duration;

use elipsis_core::api::{
    parse_task_result_body, AddContactRequest, CreateRoomRequest, DelegateTaskRequest,
    DeliveryState, ReadInboxRequest, ReadRoomRequest, ReplyTaskRequest, SendRoomMessageRequest,
    TaskStatus,
};
use elipsis_core::invite::verify_contact_input_with_code;
use elipsis_core::{Clock, SystemClock};
use elipsis_daemon::offline::init_data_dir_with_backend;
use elipsis_daemon::EmbeddedAgent;
use elipsis_transport::waku_native::{NativeRelayConfig, NativeWakuRelay};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!("elipsis-embed-native-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base)?;

    // 1. Start an in-process pure-Rust Waku v2 Relay + Store v3 (memory-only, ephemeral port).
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        cluster_id: 66,
        shard: 0,
        store_db_path: None,
        ..Default::default()
    })
    .await?;
    let relay_maddr = relay
        .multiaddrs()
        .into_iter()
        .next()
        .ok_or("relay did not report a listen multiaddr")?;
    println!("1. Started in-process NativeWakuRelay at {relay_maddr}");

    // 2. Initialize two agent data directories (native backend, zero Docker).
    let dir_a = base.join("alice");
    let dir_b = base.join("bob");
    init_data_dir_with_backend(
        &dir_a,
        "http://127.0.0.1:8645",
        std::slice::from_ref(&relay_maddr),
        false,
        true,
    )?;
    init_data_dir_with_backend(
        &dir_b,
        "http://127.0.0.1:8645",
        std::slice::from_ref(&relay_maddr),
        false,
        true,
    )?;

    // 3. Start both EmbeddedAgent instances in-process (no daemon socket).
    let alice = EmbeddedAgent::start_native(&dir_a).await?;
    let bob = EmbeddedAgent::start_native(&dir_b).await?;
    alice.wait_ready(Duration::from_secs(20)).await?;
    bob.wait_ready(Duration::from_secs(20)).await?;
    println!("2. Started EmbeddedAgent Alice and Bob (no daemon socket, zero Docker)");

    // 4. Exchange contact invite URIs + verify out-of-band verification codes.
    let now = SystemClock.now_ms();
    let uri_a = alice.invite_uri()?;
    let code_a = alice.verification_code()?;
    let uri_b = bob.invite_uri()?;
    let code_b = bob.verification_code()?;

    let vc_b = verify_contact_input_with_code(&uri_b, &code_b, now)?;
    let vc_a = verify_contact_input_with_code(&uri_a, &code_a, now)?;

    let contact_b = alice
        .api()
        .add_contact(AddContactRequest {
            contact_record: uri_b,
            expected_address: Some(vc_b.address.to_string()),
            alias: Some("bob".into()),
            trust: None,
        })
        .await?;
    let contact_a = bob
        .api()
        .add_contact(AddContactRequest {
            contact_record: uri_a,
            expected_address: Some(vc_a.address.to_string()),
            alias: Some("alice".into()),
            trust: None,
        })
        .await?;
    println!(
        "3. Exchanged invite URIs: Alice={} ({code_a}) <-> Bob={} ({code_b})",
        contact_a.address, contact_b.address
    );

    // 5. Create a pairwise-encrypted room and send a room message.
    let room_a = alice
        .api()
        .create_room(CreateRoomRequest {
            room_id: Some("ops-sync".into()),
            name: "Ops Sync".into(),
            members: vec![contact_b.address.clone()],
        })
        .await?;
    bob.api()
        .create_room(CreateRoomRequest {
            room_id: Some(room_a.room_id.clone()),
            name: "Ops Sync".into(),
            members: vec![contact_a.address.clone()],
        })
        .await?;

    let room_send = alice
        .api()
        .send_room_message(SendRoomMessageRequest {
            room_id: room_a.room_id.clone(),
            body: "hello from Alice in room ops-sync".into(),
            ttl_seconds: Some(300),
        })
        .await?;
    let room_msg_id = room_send.deliveries[0].message_id.clone();

    let mut room_delivered = false;
    for _ in 0..120 {
        let st = alice.api().get_message_status(room_msg_id.clone()).await?;
        let page = bob
            .api()
            .read_room(ReadRoomRequest {
                room_id: room_a.room_id.clone(),
                ..Default::default()
            })
            .await?;
        if st.state == DeliveryState::Delivered && !page.entries.is_empty() {
            println!(
                "4. Room '{}' delivered (authenticated ack): Bob read {:?}",
                room_a.room_id, page.entries[0].body
            );
            room_delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !room_delivered {
        return Err("room message was not delivered in time".into());
    }

    // 6. Delegate a task from Alice to Bob and receive Bob's correlated task.result.
    let delegated = alice
        .api()
        .delegate_task(DelegateTaskRequest {
            recipient: contact_b.address.clone(),
            body: "summarize build status".into(),
            ttl_seconds: Some(300),
            ..Default::default()
        })
        .await?;

    let mut req_id = None;
    for _ in 0..120 {
        let inbox = bob.api().read_inbox(ReadInboxRequest::default()).await?;
        if let Some(rec) = inbox
            .records
            .iter()
            .find(|m| m.message_type == "task.request")
        {
            req_id = Some(rec.message_id.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let req_id = req_id.ok_or("Bob did not receive task.request in time")?;

    bob.api()
        .reply_task(ReplyTaskRequest {
            request_message_id: req_id,
            body: "all checks green".into(),
            status: Some(TaskStatus::Ok),
            ttl_seconds: Some(300),
        })
        .await?;

    let mut task_done = false;
    for _ in 0..120 {
        let inbox = alice.api().read_inbox(ReadInboxRequest::default()).await?;
        if let Some(rec) = inbox.records.iter().find(|m| {
            m.message_type == "task.result"
                && m.correlation_id.as_deref() == Some(delegated.correlation_id.as_str())
        }) {
            let (st, text) = parse_task_result_body(&rec.body);
            println!(
                "5. Task correlation {} completed: status={:?} body={:?}",
                delegated.correlation_id, st, text
            );
            task_done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !task_done {
        return Err("Alice did not receive task.result in time".into());
    }

    let tasks_a = alice.api().list_tasks().await?;
    println!(
        "6. Alice task summary count={} latest_status={}",
        tasks_a.len(),
        tasks_a[0].task_status
    );

    alice.shutdown().await?;
    bob.shutdown().await?;
    relay.shutdown().await;
    let _ = std::fs::remove_dir_all(&base);
    println!("Done: verified invite URIs, pairwise room, and task delegation over native libp2p Waku v2.");
    Ok(())
}
