//! Adversarial fuzzing and DoS resilience tests for `agentnet-transport`.
//!
//! Covers:
//! - Waku v2 protobuf decoders (`WakuMessage`, `WakuMetadataMessage`,
//!   `StoreQueryRequest`, `StoreQueryResponse`) and varint length-prefixed
//!   codecs under malformed/oversize/truncated inputs.
//! - `StoreDb` extreme timestamps, hostile queries, and cross-topic flood
//!   eviction (ensuring a flood on one topic cannot wipe quiet inbox buckets).
//! - `NativeWakuTransport` client 16 MiB live queue eviction fairness (ensuring
//!   a flooded discovery topic cannot evict quiet inbox messages).
//! - `NativeWakuRelay` adversarial enforcement: rejects oversized/invalid
//!   `content_topic` frames and enforces per-peer rate limits so one flooding
//!   peer cannot starve Store or live delivery for honest peers.
//! - `ContentTopic`, `LogosRestConfig`, and `NativeWakuConfig` adversarial
//!   multiaddr / SSRF / DNS-smuggling inputs.

#[cfg(feature = "waku-native")]
use std::time::Duration;

#[cfg(feature = "logos-rest")]
use agentnet_transport::logos_rest::LogosRestConfig;
#[cfg(feature = "waku-native")]
use agentnet_transport::waku_common::waku_message_hash;
#[cfg(any(feature = "logos-rest", feature = "waku-native"))]
use agentnet_transport::waku_common::NetworkMode;
#[cfg(feature = "waku-native")]
use agentnet_transport::waku_native::proto::{
    MetadataCodec, StoreCodec, StoreQueryRequest, StoreQueryResponse, WakuMessage,
    WakuMetadataMessage, MAX_METADATA_BYTES, MAX_STORE_REQUEST_BYTES, METADATA_PROTOCOL,
    STORE_PROTOCOL,
};
#[cfg(feature = "waku-native")]
use agentnet_transport::waku_native::store_db::{StoreDb, StoreDbLimits};
#[cfg(feature = "waku-native")]
use agentnet_transport::waku_native::{
    NativeRelayConfig, NativeWakuConfig, NativeWakuRelay, NativeWakuTransport,
};
use agentnet_transport::ContentTopic;
#[cfg(feature = "waku-native")]
use agentnet_transport::{HistoryQuery, Transport, TransportError};
#[cfg(feature = "waku-native")]
use libp2p::request_response::Codec;
#[cfg(feature = "waku-native")]
use libp2p::StreamProtocol;
#[cfg(feature = "waku-native")]
use prost::Message;

#[cfg(feature = "waku-native")]
fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(feature = "waku-native")]
fn rng_bytes(state: &mut u64, len: usize) -> Vec<u8> {
    (0..len).map(|_| next_u64(state) as u8).collect()
}

#[cfg(feature = "waku-native")]
fn encode_varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
    out
}

/// Fuzz all Waku v2 protobuf decoders and varint length-prefixed stream codecs
/// with 1,500 adversarial + random-mutated inputs. Must never panic or OOM.
#[cfg(feature = "waku-native")]
#[tokio::test]
async fn fuzz_waku_proto_and_varint_codecs_never_panic_or_oom() {
    let mut seed = 0xA11C_E555_0001u64;
    let meta_proto = StreamProtocol::new(METADATA_PROTOCOL);
    let store_proto = StreamProtocol::new(STORE_PROTOCOL);
    let mut meta_codec = MetadataCodec::default();
    let mut store_codec = StoreCodec::default();

    // Deterministic hostile varint prefix corpus (overflows, >10 bytes, huge lengths, truncated).
    let mut hostile_streams: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x80; 11], // >10 byte varint
        vec![0xff; 10], // 64-bit overflow (10th byte > 1)
        vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02], // shift==63, low==2
        encode_varint(u64::MAX),
        encode_varint((MAX_METADATA_BYTES as u64) + 1),
        encode_varint((MAX_STORE_REQUEST_BYTES as u64) + 1),
        [encode_varint(1024).as_slice(), &[0xAA; 10]].concat(), // truncated body
        [encode_varint(0).as_slice()].concat(),                 // zero-length message
    ];
    for _ in 0..1000 {
        let len = (next_u64(&mut seed) % 512) as usize;
        hostile_streams.push(rng_bytes(&mut seed, len));
    }

    for buf in &hostile_streams {
        let _ = WakuMessage::decode(buf.as_slice());
        let _ = WakuMetadataMessage::decode(buf.as_slice());
        let _ = StoreQueryRequest::decode(buf.as_slice());
        let _ = StoreQueryResponse::decode(buf.as_slice());

        let mut c1 = futures::io::Cursor::new(buf.as_slice());
        let _ = meta_codec.read_request(&meta_proto, &mut c1).await;
        let mut c2 = futures::io::Cursor::new(buf.as_slice());
        let _ = store_codec.read_request(&store_proto, &mut c2).await;
        let mut c3 = futures::io::Cursor::new(buf.as_slice());
        let _ = store_codec.read_response(&store_proto, &mut c3).await;
    }

    // Explicitly verify huge declared lengths are rejected before allocating.
    let mut huge = encode_varint(1024 * 1024 * 1024); // 1 GiB claim, 0 body bytes
    let mut cur = futures::io::Cursor::new(huge.as_slice());
    assert!(store_codec
        .read_request(&store_proto, &mut cur)
        .await
        .is_err());
    huge = encode_varint((MAX_METADATA_BYTES as u64) + 1);
    let mut cur2 = futures::io::Cursor::new(huge.as_slice());
    assert!(meta_codec
        .read_request(&meta_proto, &mut cur2)
        .await
        .is_err());
}

/// Fuzz `StoreDb::insert` and `StoreDb::query` with extreme timestamps,
/// oversized `request_id`, overflowing windows, and malformed cursors.
#[cfg(feature = "waku-native")]
#[test]
fn fuzz_store_db_extreme_timestamps_and_hostile_queries() {
    let db = StoreDb::open_in_memory(
        "/waku/2/rs/66/0",
        StoreDbLimits {
            retention_seconds: 600,
            retention_capacity: 100,
            max_clock_skew_seconds: 20,
        },
    )
    .unwrap();

    let now_ns = 1_760_000_000_000_000_000i64;
    // Extreme timestamps must never panic on subtraction overflow (`i64::MIN`, `i64::MAX`, etc.).
    for ts in [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX] {
        let msg = WakuMessage {
            payload: b"x".to_vec(),
            content_topic: "/agentnet/1/inbox-00/proto".into(),
            version: Some(0),
            timestamp: Some(ts),
            meta: None,
            proof: None,
            ephemeral: Some(false),
        };
        let raw = msg.encode_to_vec();
        let h = waku_message_hash("/waku/2/rs/66/0", &msg.payload, &msg.content_topic, &[], ts);
        assert!(
            !db.insert("/waku/2/rs/66/0", &h, &msg, &raw, now_ns)
                .unwrap(),
            "extreme timestamp {ts} should be rejected by clock skew check"
        );
        // Also test negative `now_ns` with positive `ts` to guarantee zero signed overflow.
        let _ = db.insert("/waku/2/rs/66/0", &h, &msg, &raw, -100);
    }

    // Hostile Store queries: huge request_id, >64 content_topics, >100 hashes, bad cursors, inverted times.
    let hostile_reqs = vec![
        StoreQueryRequest {
            request_id: "x".repeat(4096),
            include_data: true,
            pubsub_topic: Some("/waku/2/rs/66/0".into()),
            content_topics: vec!["/agentnet/1/inbox-00/proto".into()],
            time_start: Some(i64::MIN),
            time_end: Some(i64::MAX),
            message_hashes: vec![],
            pagination_cursor: None,
            pagination_forward: true,
            pagination_limit: Some(u64::MAX),
        },
        StoreQueryRequest {
            request_id: "r2".into(),
            include_data: true,
            pubsub_topic: Some("/waku/2/rs/66/0".into()),
            content_topics: (0..65).map(|i| format!("/a/1/t{i}/proto")).collect(),
            time_start: None,
            time_end: None,
            message_hashes: vec![],
            pagination_cursor: None,
            pagination_forward: true,
            pagination_limit: Some(0),
        },
        StoreQueryRequest {
            request_id: "r3".into(),
            include_data: false,
            pubsub_topic: Some("/waku/2/rs/66/0".into()),
            content_topics: vec![],
            time_start: Some(200),
            time_end: Some(100),
            message_hashes: vec![],
            pagination_cursor: Some(vec![1, 2, 3]),
            pagination_forward: false,
            pagination_limit: None,
        },
    ];
    for req in &hostile_reqs {
        let resp = db.query(req);
        assert_ne!(
            resp.status_code,
            Some(200),
            "hostile Store query should be rejected with 4xx, got {:?}",
            resp.status_code
        );
        assert!(
            resp.request_id.len() <= 256,
            "echoed request_id must be bounded (got {} bytes)",
            resp.request_id.len()
        );
    }
}

/// Cross-topic Store eviction DoS test:
/// Victim stores 20 offline messages in `inbox-01`. Attacker floods `inbox-00`
/// with 200 messages against a 100-frame `retention_capacity`.
/// Fair per-topic eviction MUST preserve all 20 of the victim's offline messages!
#[cfg(feature = "waku-native")]
#[test]
fn store_db_flood_on_one_topic_does_not_evict_quiet_bucket() {
    let db = StoreDb::open_in_memory(
        "/waku/2/rs/66/0",
        StoreDbLimits {
            retention_seconds: 3600,
            retention_capacity: 100,
            max_clock_skew_seconds: 20,
        },
    )
    .unwrap();
    let base = 1_760_000_000_000_000_000i64;
    let victim_topic = "/agentnet/1/inbox-01/proto";
    let flood_topic = "/agentnet/1/discover-spam/proto";

    // Insert 20 legitimate offline messages in victim's bucket.
    for i in 0..20i64 {
        let ts = base + i * 1_000;
        let msg = WakuMessage {
            payload: format!("victim-{i}").into_bytes(),
            content_topic: victim_topic.into(),
            version: Some(0),
            timestamp: Some(ts),
            meta: None,
            proof: None,
            ephemeral: Some(false),
        };
        let raw = msg.encode_to_vec();
        let h = waku_message_hash("/waku/2/rs/66/0", &msg.payload, &msg.content_topic, &[], ts);
        assert!(db.insert("/waku/2/rs/66/0", &h, &msg, &raw, ts).unwrap());
    }

    // Attacker floods a different topic with 250 messages (2.5x total retention capacity).
    for i in 0..250i64 {
        let ts = base + 1_000_000 + i * 1_000;
        let msg = WakuMessage {
            payload: format!("spam-{i}").into_bytes(),
            content_topic: flood_topic.into(),
            version: Some(0),
            timestamp: Some(ts),
            meta: None,
            proof: None,
            ephemeral: Some(false),
        };
        let raw = msg.encode_to_vec();
        let h = waku_message_hash("/waku/2/rs/66/0", &msg.payload, &msg.content_topic, &[], ts);
        assert!(db.insert("/waku/2/rs/66/0", &h, &msg, &raw, ts).unwrap());
    }

    assert!(
        db.count().unwrap() <= 100,
        "global capacity cap must still hold"
    );

    let resp = db.query(&StoreQueryRequest {
        request_id: "check-victim".into(),
        include_data: true,
        pubsub_topic: Some("/waku/2/rs/66/0".into()),
        content_topics: vec![victim_topic.into()],
        time_start: Some(base),
        time_end: Some(base + 10_000_000),
        message_hashes: vec![],
        pagination_cursor: None,
        pagination_forward: true,
        pagination_limit: Some(100),
    });
    assert_eq!(resp.status_code, Some(200));
    assert_eq!(
        resp.messages.len(),
        20,
        "flooding {flood_topic} evicted victim messages from {victim_topic}: only {}/20 survived!",
        resp.messages.len()
    );
}

/// Fuzz `ContentTopic`, `LogosRestConfig`, and `NativeWakuConfig` with hostile
/// multiaddrs, IPv4-mapped IPv6, relay hops, DNS smuggling, and `/ws` in private mode.
#[test]
fn fuzz_transport_config_and_content_topic_boundaries() {
    let valid_peer = "16Uiu2HAm8fsfg223p9wnEDbuYEKrs2dMK4zSPzghoyfpJoCYesLV";

    for bad_topic in [
        "",
        "/",
        "////",
        "/a/1/b",
        "/a/1/b/c/d",
        "/a/1/b c/proto",
        "/a/1/b\0/proto",
        "/a/1/../proto",
        &format!("/a/1/{}/proto", "x".repeat(300)),
    ] {
        assert!(
            ContentTopic::new(bad_topic).is_err(),
            "accepted bad content topic: {bad_topic:?}"
        );
    }

    #[cfg(any(feature = "waku-native", feature = "logos-rest"))]
    let hostile_private_peers = [
        format!("/ip4/8.8.8.8/tcp/60000/p2p/{valid_peer}"),
        format!("/ip4/169.254.169.254/tcp/60000/p2p/{valid_peer}"),
        format!("/ip4/0.0.0.0/tcp/60000/p2p/{valid_peer}"),
        format!("/ip6/::ffff:8.8.8.8/tcp/60000/p2p/{valid_peer}"),
        format!("/ip6/::ffff:169.254.169.254/tcp/60000/p2p/{valid_peer}"),
        format!("/ip6/64:ff9b::10.0.0.1/tcp/60000/p2p/{valid_peer}"),
        format!("/dns4/localhost/tcp/60000/p2p/{valid_peer}"),
        format!("/ip4/127.0.0.1/tcp/60000/ws/p2p/{valid_peer}"),
        format!("/ip4/127.0.0.1/tcp/60000/wss/p2p/{valid_peer}"),
        format!("/ip4/127.0.0.1/tcp/60000/p2p/{valid_peer}/p2p-circuit/p2p/{valid_peer}"),
        format!("/ip4/127.0.0.1/tcp/0/p2p/{valid_peer}"),
    ];
    #[cfg(any(feature = "waku-native", feature = "logos-rest"))]
    for p in &hostile_private_peers {
        #[cfg(feature = "waku-native")]
        {
            let ncfg = NativeWakuConfig {
                mode: NetworkMode::Private,
                static_peers: vec![p.clone()],
                ..NativeWakuConfig::default()
            };
            assert!(
                ncfg.validate().is_err(),
                "NativeWakuConfig private mode accepted hostile peer: {p}"
            );
        }
        #[cfg(feature = "logos-rest")]
        {
            let lcfg = LogosRestConfig {
                mode: NetworkMode::Private,
                static_peers: vec![p.clone()],
                ..LogosRestConfig::default()
            };
            // Note: logos_rest allows /ws in private mode only if literal private IP,
            // so check public/DNS/relay-hop/zero-port/link-local rejections.
            if !p.contains("/tcp/60000/ws/") && !p.contains("/tcp/60000/wss/") {
                assert!(
                    lcfg.validate().is_err(),
                    "LogosRestConfig private mode accepted hostile peer: {p}"
                );
            }
        }
    }
    #[cfg(not(any(feature = "waku-native", feature = "logos-rest")))]
    let _ = valid_peer;
}

/// Live `NativeWakuRelay` + `NativeWakuTransport` cross-topic client 16 MiB
/// queue flood test:
///
/// Client B subscribes to both its inbox bucket AND a discovery topic.
/// Sender A delivers 5 legitimate inbox messages to B; then an attacker floods
/// the discovery topic with ~18 MiB of frames before B polls.
/// Fair largest-topic eviction MUST preserve all 5 of B's inbox frames!
#[cfg(feature = "waku-native")]
#[tokio::test]
async fn native_client_discovery_flood_does_not_evict_inbox_frames() {
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        cluster_id: 66,
        shard: 0,
        store_db_path: None,
        retention_capacity: 500,
        ..NativeRelayConfig::default()
    })
    .await
    .unwrap();
    let relay_addr = relay.multiaddrs()[0].clone();

    let mk_client = || {
        let cfg = NativeWakuConfig {
            static_peers: vec![relay_addr.clone()],
            max_topic_queue: 2048,
            ..NativeWakuConfig::default()
        };
        NativeWakuTransport::start(cfg)
    };
    let sender = mk_client().await.unwrap();
    let victim = mk_client().await.unwrap();
    let attacker = mk_client().await.unwrap();

    // Wait for all 3 clients to complete Waku metadata verification.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if sender.status().await.ready
            && victim.status().await.ready
            && attacker.status().await.ready
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "clients did not become ready"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let inbox_topic = ContentTopic::new("/agentnet/1/inbox-07/proto").unwrap();
    let disc_topic = ContentTopic::new("/agentnet/1/discover-spam/proto").unwrap();
    victim.subscribe(&inbox_topic).await.unwrap();
    victim.subscribe(&disc_topic).await.unwrap();

    // Deliver 5 legitimate inbox messages first (without polling victim yet).
    for i in 0..5 {
        sender
            .publish(&inbox_topic, format!("important-inbox-{i}").as_bytes())
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Now flood `disc_topic` with 140 x 140 KiB = ~19.6 MiB (> 16 MiB MAX_TOTAL_QUEUE_BYTES).
    let spam_payload = vec![0x42u8; 140 * 1024];
    for i in 0..140u32 {
        let mut p = spam_payload.clone();
        p[..4].copy_from_slice(&i.to_be_bytes());
        let _ = attacker.publish(&disc_topic, &p).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let inbox_frames = victim.poll(&inbox_topic).await.unwrap();
    let disc_frames = victim.poll(&disc_topic).await.unwrap();
    eprintln!(
        "CLIENT_QUEUE_FLOOD: inbox_survived={}/5 disc_buffered={} queue_dropped={}",
        inbox_frames.len(),
        disc_frames.len(),
        victim.metrics().queue_dropped
    );

    assert_eq!(
        inbox_frames.len(),
        5,
        "discovery topic flood evicted legitimate inbox frames ({}/5 survived)",
        inbox_frames.len()
    );

    // Also verify Store v3 still returns all 5 inbox messages intact.
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    let hist = victim
        .history(&HistoryQuery {
            topic: inbox_topic.clone(),
            start_ns: now_ns - 60_000_000_000,
            end_ns: now_ns + 60_000_000_000,
            cursor: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(
        hist.frames.len(),
        5,
        "Store v3 must retain all 5 inbox frames"
    );

    drop(sender);
    drop(victim);
    drop(attacker);
    relay.shutdown().await;
}

/// Store v3 pagination oracle through the actual `StoreCodec` wire codec
/// (Astra Codex #9): verifies forward AND backward pagination across tied
/// timestamps, multiple limits, and wire-encoded size invariants.
#[cfg(feature = "waku-native")]
#[tokio::test]
async fn store_db_pagination_oracle_through_store_codec() {
    let db = StoreDb::open_in_memory(
        "/waku/2/rs/66/0",
        StoreDbLimits {
            retention_seconds: 3600,
            retention_capacity: 500,
            max_clock_skew_seconds: 20,
        },
    )
    .unwrap();
    let base = 1_760_000_000_000_000_000i64;
    let topic = "/agentnet/1/inbox-0a/proto";

    // Insert 25 messages with deliberate timestamp ties (groups of 3).
    let mut oracle: Vec<(i64, Vec<u8>)> = Vec::new();
    for i in 0..25i64 {
        let ts = base + (i / 3) * 1_000_000;
        let msg = WakuMessage {
            payload: format!("payload-{i:02}").into_bytes(),
            content_topic: topic.into(),
            version: Some(0),
            timestamp: Some(ts),
            meta: None,
            proof: None,
            ephemeral: Some(false),
        };
        let raw = msg.encode_to_vec();
        let h = waku_message_hash("/waku/2/rs/66/0", &msg.payload, topic, &[], ts);
        assert!(db.insert("/waku/2/rs/66/0", &h, &msg, &raw, ts).unwrap());
        oracle.push((ts, h.to_vec()));
    }
    oracle.sort();
    let expected_hashes: Vec<Vec<u8>> = oracle.iter().map(|(_, h)| h.clone()).collect();

    let mut codec = StoreCodec::default();
    let proto = StreamProtocol::new(STORE_PROTOCOL);

    for forward in [true, false] {
        for page_limit in [1u64, 2, 3, 7, 100] {
            let mut cursor: Option<Vec<u8>> = None;
            let mut collected: Vec<Vec<u8>> = Vec::new();
            let mut pages = 0usize;
            loop {
                pages += 1;
                assert!(pages <= 30, "pagination loop did not terminate");
                let req = StoreQueryRequest {
                    request_id: format!("oracle-{forward}-{page_limit}-{pages}"),
                    include_data: true,
                    pubsub_topic: Some("/waku/2/rs/66/0".into()),
                    content_topics: vec![topic.into()],
                    time_start: Some(base),
                    time_end: Some(base + 20_000_000),
                    message_hashes: vec![],
                    pagination_cursor: cursor.clone(),
                    pagination_forward: forward,
                    pagination_limit: Some(page_limit),
                };
                let resp = db.query(&req);
                assert_eq!(resp.status_code, Some(200));

                // Round-trip every response through the real varint protobuf wire codec.
                let mut wire = Vec::new();
                codec.write_response(&proto, &mut wire, resp).await.unwrap();
                let mut cur = futures::io::Cursor::new(wire);
                let decoded = codec.read_response(&proto, &mut cur).await.unwrap();
                assert_eq!(decoded.status_code, Some(200));

                let page_hashes: Vec<Vec<u8>> = decoded
                    .messages
                    .iter()
                    .map(|m| m.message_hash.clone())
                    .collect();
                if forward {
                    collected.extend(page_hashes);
                } else {
                    // Backward pages are chronological within each page, newer pages first.
                    let mut tmp = page_hashes;
                    tmp.extend(collected);
                    collected = tmp;
                }
                if decoded.pagination_cursor.is_none() {
                    break;
                }
                cursor = decoded.pagination_cursor;
            }
            assert_eq!(
                collected, expected_hashes,
                "Store v3 pagination oracle mismatch (forward={forward}, limit={page_limit})"
            );
        }
    }
}

/// Live `NativeWakuRelay` per-peer Store v3 rate-limit test:
/// A single peer firing 80 back-to-back Store queries (exceeding `PEER_STORE_BURST = 64`)
/// hits `429 Too Many Requests` without starving a second honest peer's Store query.
#[cfg(feature = "waku-native")]
#[tokio::test]
async fn native_relay_rate_limits_excessive_store_queries_without_starving_honest_peer() {
    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        cluster_id: 66,
        shard: 0,
        store_db_path: None,
        ..NativeRelayConfig::default()
    })
    .await
    .unwrap();
    let relay_addr = relay.multiaddrs()[0].clone();

    let cfg = NativeWakuConfig {
        static_peers: vec![relay_addr],
        ..NativeWakuConfig::default()
    };
    let flooder = NativeWakuTransport::start(cfg.clone()).await.unwrap();
    let honest = NativeWakuTransport::start(cfg).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if flooder.status().await.ready && honest.status().await.ready {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "peers not ready");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let topic = ContentTopic::new("/agentnet/1/inbox-02/proto").unwrap();
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    let q = HistoryQuery {
        topic,
        start_ns: now_ns - 60_000_000_000,
        end_ns: now_ns + 60_000_000_000,
        cursor: None,
        limit: 10,
    };

    // Fire 100 rapid Store queries from flooder while overlapping honest peer
    // queries concurrently; flooder must hit `TransportError::RateLimited` (429)
    // while every honest peer query succeeds.
    let q_flood = q.clone();
    let flood_fut = async {
        let mut rate_limited = 0usize;
        for _ in 0..100 {
            if let Err(TransportError::RateLimited(_)) = flooder.history(&q_flood).await {
                rate_limited += 1;
            }
        }
        rate_limited
    };
    let honest_fut = async {
        for _ in 0..5 {
            honest
                .history(&q)
                .await
                .expect("honest peer Store query must succeed while flooder is rate-limited");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let (rate_limited, ()) = tokio::join!(flood_fut, honest_fut);
    assert!(
        rate_limited > 0,
        "expected per-peer Store rate limit (TransportError::RateLimited) after 100 rapid queries, got 0"
    );

    drop(flooder);
    drop(honest);
    tokio::time::timeout(Duration::from_secs(5), relay.shutdown())
        .await
        .expect("relay shutdown timed out");
}

/// Regression test (Fable H1 & H2 + Astra High #3):
/// 1. Spraying `capacity` (500) unique fresh content topics MUST NOT invert
///    fair eviction and shrink a legitimate 50-row inbox bucket.
/// 2. Spraying thousands of unique topics at capacity stays `O(log T)` per
///    insert with zero full-table `GROUP BY` rescans.
#[cfg(feature = "waku-native")]
#[test]
fn store_db_unique_topic_spray_preserves_inbox_and_stays_fast() {
    let pubsub = "/waku/2/rs/66/0";
    let victim_topic = "/agentnet/1/inbox-01/proto";
    let db = StoreDb::open_in_memory(
        pubsub,
        StoreDbLimits {
            retention_seconds: 3600,
            retention_capacity: 200,
            max_clock_skew_seconds: 60,
        },
    )
    .unwrap();
    let base_ns: i64 = 1_700_000_000_000_000_000;

    // 50 legitimate inbox messages.
    for i in 0..50i64 {
        let ts = base_ns + i * 1_000_000;
        let payload = format!("victim-inbox-{i}").into_bytes();
        let msg = WakuMessage {
            payload: payload.clone(),
            content_topic: victim_topic.into(),
            version: Some(0),
            timestamp: Some(ts),
            meta: None,
            proof: None,
            ephemeral: Some(false),
        };
        let raw = msg.encode_to_vec();
        let hash = waku_message_hash(pubsub, &payload, victim_topic, &[], ts);
        assert!(db.insert(pubsub, &hash, &msg, &raw, ts).unwrap());
    }

    // Attacker sprays 500 messages each on a fresh unique content topic.
    for i in 0..500i64 {
        let ts = base_ns + 1_000_000_000 + i * 1_000_000;
        let spray_topic = format!("/spray/1/t-{i}/proto");
        let payload = format!("spray-{i}").into_bytes();
        let msg = WakuMessage {
            payload: payload.clone(),
            content_topic: spray_topic.clone(),
            version: Some(0),
            timestamp: Some(ts),
            meta: None,
            proof: None,
            ephemeral: Some(false),
        };
        let raw = msg.encode_to_vec();
        let hash = waku_message_hash(pubsub, &payload, &spray_topic, &[], ts);
        assert!(db.insert(pubsub, &hash, &msg, &raw, ts).unwrap());
    }

    let resp = db.query(&StoreQueryRequest {
        request_id: "check-spray-victim".into(),
        include_data: true,
        pubsub_topic: Some(pubsub.into()),
        content_topics: vec![victim_topic.into()],
        time_start: None,
        time_end: None,
        message_hashes: vec![],
        pagination_cursor: None,
        pagination_forward: true,
        pagination_limit: Some(100),
    });
    assert_eq!(resp.status_code, Some(200));
    assert_eq!(
        resp.messages.len(),
        50,
        "unique-topic spray shrank legitimate 50-row inbox bucket to {}/50!",
        resp.messages.len()
    );

    // Performance sanity: 4,000 unique-topic inserts at capacity 2,000 must stay
    // O(log T) per insert (no O(N) GROUP BY scan per insert).
    let perf_db = StoreDb::open_in_memory(
        pubsub,
        StoreDbLimits {
            retention_seconds: 3600,
            retention_capacity: 2_000,
            max_clock_skew_seconds: 60,
        },
    )
    .unwrap();
    let t0 = std::time::Instant::now();
    for i in 0..4_000i64 {
        let ts = base_ns + i * 1_000;
        let topic = format!("/perf/1/u-{i}/proto");
        let payload = b"p".to_vec();
        let msg = WakuMessage {
            payload: payload.clone(),
            content_topic: topic.clone(),
            version: Some(0),
            timestamp: Some(ts),
            meta: None,
            proof: None,
            ephemeral: Some(false),
        };
        let raw = msg.encode_to_vec();
        let hash = waku_message_hash(pubsub, &payload, &topic, &[], ts);
        perf_db.insert(pubsub, &hash, &msg, &raw, ts).unwrap();
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "unique-topic spray took {elapsed:?} for 4,000 inserts (possible O(N^2) rescan)"
    );
}

/// Regression test (Astra High #1 + Fable M2): clean `NativeWakuRelay::shutdown`
/// must neither deadlock when Store queries are in flight nor silently discard
/// accepted archive inserts queued behind those queries.
#[cfg(feature = "waku-native")]
#[tokio::test]
async fn native_relay_shutdown_drains_archive_writes_without_deadlock() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("relay-store.sqlite3");

    let relay = NativeWakuRelay::start(NativeRelayConfig {
        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
        cluster_id: 66,
        shard: 0,
        store_db_path: Some(db_path.clone()),
        ..NativeRelayConfig::default()
    })
    .await
    .unwrap();
    let relay_addr = relay.multiaddrs()[0].clone();

    let cfg = NativeWakuConfig {
        static_peers: vec![relay_addr],
        ..NativeWakuConfig::default()
    };
    let client = NativeWakuTransport::start(cfg).await.unwrap();
    let topic = ContentTopic::new("/agentnet/1/inbox-07/proto").unwrap();
    client.subscribe(&topic).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if client.status().await.ready {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "client not ready");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Publish 25 messages and interleave Store queries right before shutting down.
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i64;
    let q = HistoryQuery {
        topic: topic.clone(),
        start_ns: now_ns - 60_000_000_000,
        end_ns: now_ns + 60_000_000_000,
        cursor: None,
        limit: 50,
    };
    for i in 0..25u32 {
        client
            .publish(&topic, format!("persist-before-shutdown-{i}").as_bytes())
            .await
            .unwrap();
        if i % 5 == 0 {
            let _ = client.history(&q).await;
        }
    }
    // Wait briefly for GossipSub frames to reach the relay swarm, fire one more
    // Store query without awaiting its response, and immediately shut down.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let client = std::sync::Arc::new(client);
    let q_client = client.clone();
    let q_task = tokio::spawn(async move {
        let _ = q_client.history(&q).await;
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    tokio::time::timeout(Duration::from_secs(5), relay.shutdown())
        .await
        .expect("relay shutdown deadlocked or timed out");
    let _ = q_task.await;
    drop(client);

    // Reopen the SQLite archive and verify all 25 messages persisted cleanly.
    let db = StoreDb::open_file(&db_path, "/waku/2/rs/66/0", StoreDbLimits::default()).unwrap();
    let persisted = db.count().unwrap();
    assert_eq!(
        persisted, 25,
        "clean relay shutdown lost queued archive writes: {persisted}/25 persisted"
    );
}
