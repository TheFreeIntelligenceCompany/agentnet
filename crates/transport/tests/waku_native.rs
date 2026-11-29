#![cfg(feature = "waku-native")]

use std::time::{Duration, Instant};

use agentnet_transport::waku_common::{NetworkMode, MAX_HISTORY_WINDOW_NS};
use agentnet_transport::waku_native::{
    generate_node_key, NativeRelayConfig, NativeWakuConfig, NativeWakuRelay, NativeWakuTransport,
};
use agentnet_transport::{ContentTopic, FrameSource, HistoryQuery, Transport, TransportError};

async fn wait_ready(t: &NativeWakuTransport, timeout: Duration) {
    let start = Instant::now();
    loop {
        let st = t.status().await;
        if st.ready {
            return;
        }
        assert!(
            start.elapsed() < timeout,
            "transport never became ready (last status: {st:?})"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn poll_until(
    t: &NativeWakuTransport,
    topic: &ContentTopic,
    want: usize,
    timeout: Duration,
) -> Vec<agentnet_transport::InboundFrame> {
    let start = Instant::now();
    let mut got = Vec::new();
    while got.len() < want {
        got.extend(t.poll(topic).await.unwrap());
        if got.len() >= want {
            break;
        }
        assert!(
            start.elapsed() < timeout,
            "timed out waiting for {want} frame(s), got {}",
            got.len()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    got
}

fn client_cfg(relay_maddr: &str) -> NativeWakuConfig {
    NativeWakuConfig {
        static_peers: vec![relay_maddr.to_owned()],
        redial_interval: Duration::from_millis(250),
        ..Default::default()
    }
}

#[tokio::test]
async fn live_roundtrip_and_self_echo_over_native_relay() {
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let relay_maddr = relay.multiaddrs()[0].clone();

    let a = NativeWakuTransport::start(client_cfg(&relay_maddr))
        .await
        .unwrap();
    let b = NativeWakuTransport::start(client_cfg(&relay_maddr))
        .await
        .unwrap();
    wait_ready(&a, Duration::from_secs(10)).await;
    wait_ready(&b, Duration::from_secs(10)).await;
    // Allow GossipSub mesh graft heartbeat to settle.
    tokio::time::sleep(Duration::from_millis(700)).await;

    let topic_a = ContentTopic::new("/agentnet/1/inbox-0a/proto").unwrap();
    let topic_b = ContentTopic::new("/agentnet/1/inbox-0b/proto").unwrap();
    a.subscribe(&topic_a).await.unwrap();
    b.subscribe(&topic_b).await.unwrap();

    let rec_ab = a.publish(&topic_b, b"hello from A").await.unwrap();
    let got_b = poll_until(&b, &topic_b, 1, Duration::from_secs(10)).await;
    assert_eq!(got_b[0].payload, b"hello from A");
    assert_eq!(got_b[0].transport_id, rec_ab.transport_id);
    assert_eq!(got_b[0].source, FrameSource::Live);

    // Self-delivery echo on subscribed topic.
    let rec_self = a.publish(&topic_a, b"note to self").await.unwrap();
    let got_self = poll_until(&a, &topic_a, 1, Duration::from_secs(5)).await;
    assert_eq!(got_self[0].payload, b"note to self");
    assert_eq!(got_self[0].transport_id, rec_self.transport_id);

    // Reply B -> A.
    let rec_ba = b.publish(&topic_a, b"reply from B").await.unwrap();
    let got_a = poll_until(&a, &topic_a, 1, Duration::from_secs(10)).await;
    assert_eq!(got_a[0].payload, b"reply from B");
    assert_eq!(got_a[0].transport_id, rec_ba.transport_id);

    relay.shutdown().await;
}

#[tokio::test]
async fn offline_recipient_recovers_from_native_store_v3_with_pagination() {
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let relay_maddr = relay.multiaddrs()[0].clone();

    let a = NativeWakuTransport::start(client_cfg(&relay_maddr))
        .await
        .unwrap();
    wait_ready(&a, Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    let topic_b = ContentTopic::new("/agentnet/1/inbox-0c/proto").unwrap();
    let mut expected_ids = Vec::new();
    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;
    for i in 0..12u32 {
        let rec = a
            .publish(&topic_b, format!("offline-msg-{i}").as_bytes())
            .await
            .unwrap();
        min_ts = min_ts.min(rec.timestamp_ns);
        max_ts = max_ts.max(rec.timestamp_ns);
        expected_ids.push(rec.transport_id);
    }
    // Give the relay a brief moment to ingest all 12 frames into SQLite.
    tokio::time::sleep(Duration::from_millis(400)).await;

    // B starts AFTER all 12 messages were published.
    let b = NativeWakuTransport::start(client_cfg(&relay_maddr))
        .await
        .unwrap();
    wait_ready(&b, Duration::from_secs(10)).await;

    let mut cursor = None;
    let mut recovered = Vec::new();
    let mut pages = 0usize;
    loop {
        let page = b
            .history(&HistoryQuery {
                topic: topic_b.clone(),
                start_ns: min_ts - 1_000_000_000,
                end_ns: max_ts + 1_000_000_000,
                cursor: cursor.clone(),
                limit: 5,
            })
            .await
            .unwrap();
        pages += 1;
        for f in page.frames {
            assert_eq!(f.source, FrameSource::History);
            recovered.push(f);
        }
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    assert_eq!(pages, 3);
    assert_eq!(recovered.len(), 12);
    for (i, f) in recovered.iter().enumerate() {
        assert_eq!(f.payload, format!("offline-msg-{i}").as_bytes());
        assert_eq!(f.transport_id, expected_ids[i]);
    }
    assert_eq!(b.metrics().hash_mismatches, 0);
    assert_eq!(b.max_history_window_ns(), MAX_HISTORY_WINDOW_NS);

    relay.shutdown().await;
}

#[tokio::test]
async fn relay_restart_preserves_store_and_clients_redial_automatically() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("relay-store.sqlite3");
    let (relay_key, _) = generate_node_key();

    let relay1 = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        node_key_hex: Some(relay_key.clone()),
        store_db_path: Some(db_path.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    let bound_addr = relay1.listen_addrs()[0].to_string();
    let relay_maddr = relay1.multiaddrs()[0].clone();

    let a = NativeWakuTransport::start(client_cfg(&relay_maddr))
        .await
        .unwrap();
    wait_ready(&a, Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    let topic = ContentTopic::new("/agentnet/1/inbox-0d/proto").unwrap();
    let rec1 = a.publish(&topic, b"before restart").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Stop the relay completely.
    relay1.shutdown().await;
    // Wait until A notices disconnect.
    let start = Instant::now();
    while a.status().await.ready && start.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!a.status().await.ready);

    // Restart the relay on the same port, key, and SQLite DB.
    let relay2 = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec![bound_addr],
        node_key_hex: Some(relay_key),
        store_db_path: Some(db_path),
        ..Default::default()
    })
    .await
    .unwrap();

    // A redials automatically and recovers the pre-restart message from Store.
    wait_ready(&a, Duration::from_secs(10)).await;
    let page = a
        .history(&HistoryQuery {
            topic: topic.clone(),
            start_ns: rec1.timestamp_ns - 5_000_000_000,
            end_ns: rec1.timestamp_ns + 5_000_000_000,
            cursor: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(page.frames.len(), 1);
    assert_eq!(page.frames[0].payload, b"before restart");
    assert_eq!(page.frames[0].transport_id, rec1.transport_id);

    relay2.shutdown().await;
}

#[tokio::test]
async fn preventive_allowlist_and_cluster_mismatch_reject_peers() {
    let (key_a, pid_a) = generate_node_key();
    let (key_intruder, _) = generate_node_key();

    // Relay only allows `pid_a`.
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        cluster_id: 66,
        allowed_peer_ids: vec![pid_a.to_string()],
        ..Default::default()
    })
    .await
    .unwrap();
    let relay_maddr = relay.multiaddrs()[0].clone();

    // Authorized client A connects and becomes ready.
    let mut cfg_a = client_cfg(&relay_maddr);
    cfg_a.node_key_hex = Some(key_a);
    let a = NativeWakuTransport::start(cfg_a).await.unwrap();
    wait_ready(&a, Duration::from_secs(10)).await;

    // Unauthorized client C is rejected at admission by allow_block_list.
    let mut cfg_c = client_cfg(&relay_maddr);
    cfg_c.node_key_hex = Some(key_intruder);
    let c = NativeWakuTransport::start(cfg_c).await.unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!c.status().await.ready, "uninvited peer must not be ready");

    // Client on wrong cluster_id (67 vs 66) is disconnected after Metadata handshake.
    let relay_open = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        cluster_id: 66,
        ..Default::default()
    })
    .await
    .unwrap();
    let mut wrong_cluster = client_cfg(&relay_open.multiaddrs()[0]);
    wrong_cluster.cluster_id = 67;
    let d = NativeWakuTransport::start(wrong_cluster).await.unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !d.status().await.ready,
        "wrong cluster_id peer must be disconnected"
    );

    // Oversize payload rejected locally without touching the network.
    let topic = ContentTopic::new("/agentnet/1/inbox-01/proto").unwrap();
    let max = a.max_payload_len(&topic);
    let err = a.publish(&topic, &vec![0u8; max + 1]).await.unwrap_err();
    assert!(matches!(err, TransportError::TooLarge { .. }), "{err:?}");

    relay.shutdown().await;
    relay_open.shutdown().await;
}

#[tokio::test]
async fn wait_inbound_wakes_immediately_on_live_frame() {
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let relay_maddr = relay.multiaddrs()[0].clone();

    let a = NativeWakuTransport::start(client_cfg(&relay_maddr))
        .await
        .unwrap();
    let b = NativeWakuTransport::start(client_cfg(&relay_maddr))
        .await
        .unwrap();
    wait_ready(&a, Duration::from_secs(10)).await;
    wait_ready(&b, Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    let topic_b = ContentTopic::new("/agentnet/1/inbox-wake/proto").unwrap();
    b.subscribe(&topic_b).await.unwrap();

    // Case 0: initial verified-peer connection signals recovery_needed and wakes wait_inbound.
    assert!(
        b.take_recovery_needed(),
        "initial verified peer connection should flag prompt history recovery"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(200), b.wait_inbound())
            .await
            .expect("initial recovery wakeup permit should resolve immediately")
    );

    // Case 1: publish arrives while wait_inbound() is already awaiting.
    let waiter = tokio::spawn({
        let b_topic = topic_b.clone();
        async move {
            let t0 = Instant::now();
            let pushed = tokio::time::timeout(Duration::from_secs(5), b.wait_inbound())
                .await
                .expect("wait_inbound timed out");
            assert!(pushed, "NativeWakuTransport must report push support");
            let frames = b.poll(&b_topic).await.unwrap();
            (b, frames, t0.elapsed())
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let rec = a.publish(&topic_b, b"wake-up-1").await.unwrap();
    let (b, frames, elapsed) = waiter.await.unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].transport_id, rec.transport_id);
    assert!(
        elapsed < Duration::from_secs(2),
        "wait_inbound took unexpectedly long: {elapsed:?}"
    );

    // Case 2: stored permit when frame arrives BEFORE wait_inbound() is called.
    let rec2 = a.publish(&topic_b, b"wake-up-2").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let pushed = tokio::time::timeout(Duration::from_millis(200), b.wait_inbound())
        .await
        .expect("stored permit should wake wait_inbound immediately");
    assert!(pushed);
    let frames2 = b.poll(&topic_b).await.unwrap();
    assert_eq!(frames2.len(), 1);
    assert_eq!(frames2[0].transport_id, rec2.transport_id);

    relay.shutdown().await;
}

#[tokio::test]
async fn websocket_relay_and_client_live_and_store_v3() {
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0/ws".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let relay_ws_maddr = relay.multiaddrs()[0].clone();
    assert!(
        relay_ws_maddr.contains("/ws/p2p/"),
        "expected /ws multiaddr, got {relay_ws_maddr}"
    );

    let ws_cfg = |addr: &str| NativeWakuConfig {
        mode: NetworkMode::Public,
        enforce_peer_allowlist: true,
        static_peers: vec![addr.to_owned()],
        redial_interval: Duration::from_millis(250),
        ..Default::default()
    };

    let a = NativeWakuTransport::start(ws_cfg(&relay_ws_maddr))
        .await
        .unwrap();
    let b = NativeWakuTransport::start(ws_cfg(&relay_ws_maddr))
        .await
        .unwrap();
    wait_ready(&a, Duration::from_secs(10)).await;
    wait_ready(&b, Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    let topic = ContentTopic::new("/agentnet/1/inbox-ws/proto").unwrap();
    b.subscribe(&topic).await.unwrap();

    let rec = a.publish(&topic, b"hello over websocket").await.unwrap();
    let got = poll_until(&b, &topic, 1, Duration::from_secs(10)).await;
    assert_eq!(got[0].payload, b"hello over websocket");
    assert_eq!(got[0].transport_id, rec.transport_id);
    assert_eq!(got[0].source, FrameSource::Live);

    // Store v3 query over WebSocket as well.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let page = b
        .history(&HistoryQuery {
            topic: topic.clone(),
            start_ns: rec.timestamp_ns - 5_000_000_000,
            end_ns: rec.timestamp_ns + 5_000_000_000,
            cursor: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(page.frames.len(), 1);
    assert_eq!(page.frames[0].transport_id, rec.transport_id);
    assert_eq!(b.metrics().hash_mismatches, 0);

    relay.shutdown().await;
}

#[tokio::test]
async fn wss_dial_initiates_tls_client_hello_and_fails_closed() {
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (_, fake_peer_id) = generate_node_key();
    let wss_addr = format!("/dns4/localhost/tcp/{port}/wss/p2p/{fake_peer_id}");

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf))
            .await
            .expect("timed out waiting for TLS ClientHello")
            .unwrap();
        buf[..n].to_vec()
    });

    let client = NativeWakuTransport::start(NativeWakuConfig {
        mode: NetworkMode::Public,
        enforce_peer_allowlist: true,
        static_peers: vec![wss_addr],
        redial_interval: Duration::from_secs(60),
        ..Default::default()
    })
    .await
    .unwrap();

    let hello = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("wss client never connected to local listener")
        .unwrap();
    // TLS record layer: ContentType=Handshake (0x16), LegacyVersion=0x03 0x01..0x03,
    // HandshakeType=ClientHello (0x01), carrying SNI "localhost".
    assert!(
        hello.len() > 40,
        "expected TLS ClientHello, got {} bytes",
        hello.len()
    );
    assert_eq!(
        hello[0], 0x16,
        "first byte must be TLS Handshake record (0x16)"
    );
    assert_eq!(hello[1], 0x03, "second byte must be TLS major version 0x03");
    assert_eq!(
        hello[5], 0x01,
        "handshake message must be ClientHello (0x01)"
    );
    assert!(
        hello.windows(b"localhost".len()).any(|w| w == b"localhost"),
        "TLS ClientHello must carry SNI hostname 'localhost'"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !client.status().await.ready,
        "wss client must fail closed when TLS handshake does not complete"
    );
}

#[tokio::test]
async fn config_validation_rejects_ws_in_private_mode_wss_relay_and_zero_redial() {
    let (_, pid) = generate_node_key();
    let pid_s = pid.to_string();

    // Private mode rejects /ws and /wss peers (TCP-only private stack).
    for bad_peer in [
        format!("/ip4/127.0.0.1/tcp/8000/ws/p2p/{pid_s}"),
        format!("/ip4/10.0.0.5/tcp/8000/wss/p2p/{pid_s}"),
    ] {
        let cfg = NativeWakuConfig {
            mode: NetworkMode::Private,
            static_peers: vec![bad_peer.clone()],
            ..Default::default()
        };
        assert!(
            cfg.validate().is_err(),
            "private mode must reject {bad_peer}"
        );
    }

    // Private mode rejects wildcard 0.0.0.0 listen_addr.
    let wildcard_cfg = NativeWakuConfig {
        mode: NetworkMode::Private,
        static_peers: vec![format!("/ip4/127.0.0.1/tcp/60000/p2p/{pid_s}")],
        listen_addrs: vec!["/ip4/0.0.0.0/tcp/0".into()],
        ..Default::default()
    };
    assert!(wildcard_cfg.validate().is_err());

    // Zero redial_interval must be rejected before spawning swarm.
    let zero_redial = NativeWakuConfig {
        mode: NetworkMode::Private,
        static_peers: vec![format!("/ip4/127.0.0.1/tcp/60000/p2p/{pid_s}")],
        redial_interval: Duration::ZERO,
        ..Default::default()
    };
    assert!(zero_redial.validate().is_err());

    // Relay rejects /wss listen_addr (must listen on /ws behind TLS edge).
    let wss_relay = NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/8443/wss".into()],
        ..Default::default()
    };
    assert!(wss_relay.validate().is_err());

    // Debug output redacts node_key_hex.
    let (secret_hex, _) = generate_node_key();
    let dbg_client = format!(
        "{:?}",
        NativeWakuConfig {
            node_key_hex: Some(secret_hex.clone()),
            ..Default::default()
        }
    );
    assert!(!dbg_client.contains(&secret_hex));
    let dbg_relay = format!(
        "{:?}",
        NativeRelayConfig {
            node_key_hex: Some(secret_hex.clone()),
            ..Default::default()
        }
    );
    assert!(!dbg_relay.contains(&secret_hex));
}

#[tokio::test]
async fn evicted_store_cursor_returns_error_not_empty_page() {
    // Small capacity (3) so we can evict page 1's cursor anchor before page 2.
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        retention_capacity: 3,
        ..Default::default()
    })
    .await
    .unwrap();
    let relay_maddr = relay.multiaddrs()[0].clone();

    let a = NativeWakuTransport::start(client_cfg(&relay_maddr))
        .await
        .unwrap();
    wait_ready(&a, Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    let topic = ContentTopic::new("/agentnet/1/inbox-evict/proto").unwrap();
    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;
    for i in 0..3u32 {
        let rec = a
            .publish(&topic, format!("msg-{i}").as_bytes())
            .await
            .unwrap();
        min_ts = min_ts.min(rec.timestamp_ns);
        max_ts = max_ts.max(rec.timestamp_ns);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Fetch page 1 (limit 1) -> gets msg-0 and a cursor pointing at msg-0.
    let p1 = a
        .history(&HistoryQuery {
            topic: topic.clone(),
            start_ns: min_ts - 5_000_000_000,
            end_ns: max_ts + 5_000_000_000,
            cursor: None,
            limit: 1,
        })
        .await
        .unwrap();
    assert_eq!(p1.frames.len(), 1);
    let evicted_cursor = p1.next_cursor.expect("expected continuation cursor");

    // Publish 2 more messages so retention_capacity=3 evicts msg-0!
    for i in 3..5u32 {
        let rec = a
            .publish(&topic, format!("msg-{i}").as_bytes())
            .await
            .unwrap();
        max_ts = max_ts.max(rec.timestamp_ns);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Page 2 with the evicted cursor MUST fail with HistoryUnavailable (status 400),
    // never returning an empty 200 page that would advance the client watermark.
    let err = a
        .history(&HistoryQuery {
            topic,
            start_ns: min_ts - 5_000_000_000,
            end_ns: max_ts + 5_000_000_000,
            cursor: Some(evicted_cursor),
            limit: 2,
        })
        .await
        .expect_err("evicted cursor must return error");
    assert!(
        matches!(err, TransportError::HistoryUnavailable(_)),
        "expected HistoryUnavailable, got {err:?}"
    );

    relay.shutdown().await;
}

#[tokio::test]
async fn hub_relay_delivers_live_to_20_concurrent_clients_without_pruning() {
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let relay_maddr = relay.multiaddrs()[0].clone();
    let topic = ContentTopic::new("/agentnet/1/inbox-fanout/proto").unwrap();

    // Connect 20 independent leaf clients to the single hub relay (well above
    // the legacy mesh_n_high=12 cap that used to prune peers 13..20).
    let mut clients = Vec::with_capacity(20);
    for _ in 0..20 {
        let c = NativeWakuTransport::start(client_cfg(&relay_maddr))
            .await
            .unwrap();
        c.subscribe(&topic).await.unwrap();
        clients.push(c);
    }
    for c in &clients {
        wait_ready(c, Duration::from_secs(10)).await;
    }
    // Wait past several GossipSub heartbeats (500ms) so any pruning would have occurred.
    tokio::time::sleep(Duration::from_millis(1600)).await;

    let payload = b"broadcast-to-all-20-leaf-peers".to_vec();
    let receipt = clients[0].publish(&topic, &payload).await.unwrap();

    // Every single one of the other 19 peers must receive the frame LIVE within 3s.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    for (idx, c) in clients.iter().enumerate().skip(1) {
        let mut got = false;
        while tokio::time::Instant::now() < deadline {
            let frames = c.poll(&topic).await.unwrap();
            if frames
                .iter()
                .any(|f| f.transport_id == receipt.transport_id && f.payload == payload)
            {
                got = true;
                break;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            let _ =
                tokio::time::timeout(remaining.min(Duration::from_millis(100)), c.wait_inbound())
                    .await;
        }
        assert!(
            got,
            "leaf client #{idx} did not receive live frame (pruned out of hub relay mesh?)"
        );
    }

    relay.shutdown().await;
}

#[tokio::test]
async fn multi_relay_failover_continues_live_and_store_after_primary_relay_dies() {
    let relay1 = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let relay2 = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        ..Default::default()
    })
    .await
    .unwrap();
    let r1 = relay1.multiaddrs()[0].clone();
    let r2 = relay2.multiaddrs()[0].clone();

    let dual_cfg = || NativeWakuConfig {
        mode: NetworkMode::Private,
        static_peers: vec![r1.clone(), r2.clone()],
        redial_interval: Duration::from_millis(300),
        ..Default::default()
    };

    let a = NativeWakuTransport::start(dual_cfg()).await.unwrap();
    let b = NativeWakuTransport::start(dual_cfg()).await.unwrap();
    let topic = ContentTopic::new("/agentnet/1/inbox-ha/proto").unwrap();
    a.subscribe(&topic).await.unwrap();
    b.subscribe(&topic).await.unwrap();

    // Wait until both A and B are connected to BOTH relays.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let sa = a.status().await;
        let sb = b.status().await;
        let ca = sa.peers.iter().filter(|p| p.connected).count();
        let cb = sb.peers.iter().filter(|p| p.connected).count();
        if sa.ready && sb.ready && ca == 2 && cb == 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "clients did not connect to both relays: a={sa:?} b={sb:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Kill primary relay1 mid-session.
    relay1.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Live publish + receive AND Store v3 query must seamlessly continue via relay2.
    let payload = b"after-relay1-shutdown".to_vec();
    let rec = a.publish(&topic, &payload).await.unwrap();
    let recv_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let frames = b.poll(&topic).await.unwrap();
        if frames
            .iter()
            .any(|f| f.transport_id == rec.transport_id && f.payload == payload)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < recv_deadline,
            "B did not receive live frame via surviving relay2"
        );
        let _ = tokio::time::timeout(Duration::from_millis(100), b.wait_inbound()).await;
    }

    tokio::time::sleep(Duration::from_millis(250)).await;
    let hist = b
        .history(&HistoryQuery {
            topic: topic.clone(),
            start_ns: rec.timestamp_ns - 5_000_000_000,
            end_ns: rec.timestamp_ns + 5_000_000_000,
            cursor: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert!(
        hist.frames
            .iter()
            .any(|f| f.transport_id == rec.transport_id && f.payload == payload),
        "surviving relay2 Store v3 must serve frame after relay1 died"
    );

    relay2.shutdown().await;
}
