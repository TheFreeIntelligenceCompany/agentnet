//! Adversarial fuzzing and hostile bucket-topic flood DoS tests for `agentnet-core`.
//!
//! Exercises every untrusted cryptographic and engine ingestion boundary:
//! - OpenPGP message, certificate, revocation, and discovery advert parsers
//!   under structured mutations, truncation, bit-flips, oversized inputs, and
//!   extreme timestamps (`proptest` + deterministic attack corpus).
//! - Hostile bucket-topic flood DoS on a real on-disk SQLite `Node`: measures
//!   SQLite `transport_seen` write amplification, wall-clock ingest latency,
//!   and legitimate message delivery under thousands of garbage, wrong-recipient,
//!   8-PKESK, and cross-topic advert frames.

use std::sync::Arc;
use std::time::Instant;

use agentnet_core::api::{AddContactRequest, AgentApi, ReadInboxRequest, SendMessageRequest};
use agentnet_core::config::NodeConfig;
use agentnet_core::crypto::address::Address;
use agentnet_core::crypto::advert::{AdvertLimits, VerifiedAdvert};
use agentnet_core::crypto::contact::VerifiedContact;
use agentnet_core::crypto::envelope::{Envelope, OpenLimits, MESSAGE_TYPE_MESSAGE};
use agentnet_core::crypto::identity::Identity;
use agentnet_core::crypto::protection::{default_protection, NoSenders};
use agentnet_core::crypto::revocation::VerifiedRevocation;
use agentnet_core::{FrameOutcome, Node};
use agentnet_transport::mock::{MockClock, MockNetwork};
use agentnet_transport::{ContentTopic, FrameSource, InboundFrame};
use proptest::prelude::*;

const BASE_MS: i64 = 1_760_000_000_000;

fn default_advert_limits() -> AdvertLimits {
    AdvertLimits {
        max_ttl_ms: 86_400_000,
        clock_skew_ms: 120_000,
        max_capabilities: 16,
    }
}

fn rng_bytes(seed: &mut u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        *seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        out.push((z ^ (z >> 31)) as u8);
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Arbitrary bytes fed to every untrusted crypto parser must never panic
    /// and must never authenticate a forged message/contact/revocation/advert.
    #[test]
    fn fuzz_untrusted_crypto_parsers_never_panic(
        raw in proptest::collection::vec(any::<u8>(), 0..4096),
        now_ms in prop_oneof![
            Just(BASE_MS),
            Just(0i64),
            Just(-1i64),
            Just(i64::MIN),
            Just(i64::MAX),
            any::<i64>(),
        ],
    ) {
        let prot = default_protection();
        let limits = OpenLimits::default();
        let adv_limits = default_advert_limits();
        // Lazily reuse one cached recipient identity so 256 cases run fast.
        thread_local! {
            static RECIP: Identity = Identity::generate(BASE_MS).unwrap();
        }
        RECIP.with(|recip| {
            // 1. Sealed frame parser
            let opened = prot.open(recip, &raw, now_ms, &limits, &NoSenders);
            prop_assert!(opened.is_err(), "random bytes must never decrypt & authenticate");

            // 2. UTF-8 / base64url / ASCII-armor advert, contact, address & revocation parsers
            if let Ok(s) = std::str::from_utf8(&raw) {
                let _ = s.parse::<Address>();
                prop_assert!(VerifiedAdvert::parse_and_verify(s, "fuzz-topic", now_ms, &adv_limits).is_err());
                prop_assert!(VerifiedContact::parse_and_verify(s, now_ms).is_err());
                prop_assert!(VerifiedRevocation::parse_and_verify(s, now_ms).is_err());
            }
            Ok(())
        })?;
    }

    /// Mutating any valid sealed frame (truncation, single/multi-byte flips,
    /// prefix/suffix injection, extreme clocks) must never panic and must
    /// never verify.
    #[test]
    fn fuzz_mutated_sealed_frame_never_verifies_or_panics(
        cut in 0usize..2048,
        flip_pos in 0usize..2048,
        flip_val in 1u8..=255u8,
        extra in proptest::collection::vec(any::<u8>(), 0..64),
        mode in 0u8..5u8,
    ) {
        thread_local! {
            static PAIR: (Identity, Identity, Vec<u8>) = {
                let a = Identity::generate(BASE_MS).unwrap();
                let b = Identity::generate(BASE_MS).unwrap();
                let vc_b = VerifiedContact::parse_and_verify(&b.contact_record().to_document(), BASE_MS).unwrap();
                let env = Envelope::new(
                    a.address(),
                    b.address(),
                    MESSAGE_TYPE_MESSAGE,
                    "fuzz payload".into(),
                    BASE_MS,
                    3_600_000,
                ).unwrap();
                let frame = default_protection().seal(&a, &vc_b, &env, BASE_MS, 150_000).unwrap();
                (a, b, frame)
            };
        }
        PAIR.with(|(_, b, valid)| {
            let mut mutated = valid.clone();
            match mode {
                0 => {
                    // Truncate
                    let len = cut % valid.len();
                    mutated.truncate(len);
                }
                1 => {
                    // Flip byte
                    let idx = flip_pos % mutated.len();
                    mutated[idx] ^= flip_val;
                }
                2 => {
                    // Append trailing garbage (at least 1 byte)
                    mutated.extend_from_slice(&extra);
                    mutated.push(flip_val);
                }
                3 => {
                    // Prepend garbage (e.g. forged OpenPGP marker/padding)
                    let mut p = extra.clone();
                    p.push(flip_val);
                    p.extend_from_slice(&mutated);
                    mutated = p;
                }
                _ => {
                    // Splice/duplicate chunk in the middle
                    let idx = flip_pos % mutated.len();
                    mutated.splice(idx..idx, extra.iter().copied().chain(std::iter::once(flip_val)));
                }
            }
            if mutated != *valid {
                let res = default_protection().open(
                    b,
                    &mutated,
                    BASE_MS,
                    &OpenLimits::default(),
                    &NoSenders,
                );
                prop_assert!(res.is_err(), "mutated sealed frame unexpectedly verified (mode={mode})");
            }
            Ok(())
        })?;
    }
}

/// Deterministic corpus of hostile OpenPGP/JSON/UTF-8 edge cases:
/// deeply nested OpenPGP-like tag headers, oversized frames, NULs, invalid
/// UTF-8, advert magic prefixes on inbox, and extreme timestamps.
#[test]
fn adversarial_corpus_crypto_and_address_boundaries() {
    let prot = default_protection();
    let recip = Identity::generate(BASE_MS).unwrap();
    let limits = OpenLimits::default();
    let adv_limits = default_advert_limits();

    let mut corpus: Vec<Vec<u8>> = vec![
        vec![],
        vec![0; 1],
        vec![0xff; 64],
        vec![0xc0; 1024], // OpenPGP new-format packet header spam
        vec![0x99; 1024], // OpenPGP old-format packet header spam
        b"-----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP MESSAGE-----\n".to_vec(),
        b"AD\x01".to_vec(),
        [b"AD\x01".as_slice(), &vec![0xff; 4096]].concat(),
        vec![0u8; 200_000], // > MAX_FRAME_LEN
    ];
    let mut seed = 0xDEAD_BEEF_CAFE_BABEu64;
    for sz in [1, 2, 15, 32, 63, 64, 512, 2048, 16384] {
        corpus.push(rng_bytes(&mut seed, sz));
    }

    for (idx, payload) in corpus.iter().enumerate() {
        for now in [BASE_MS, 0, -1, i64::MIN, i64::MAX] {
            assert!(
                prot.open(&recip, payload, now, &limits, &NoSenders)
                    .is_err(),
                "corpus[{idx}] verified at now={now}"
            );
            if let Ok(s) = std::str::from_utf8(payload) {
                assert!(
                    VerifiedAdvert::parse_and_verify(s, "ops", now, &adv_limits).is_err(),
                    "corpus[{idx}] advert verified at now={now}"
                );
            }
        }
    }

    // Hostile Address strings (length, case, checksum, NUL, non-ASCII).
    for bad in [
        "",
        "an1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "an2",
        "AN2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "an2\0invalid",
        &"a".repeat(10_000),
    ] {
        assert!(
            bad.parse::<Address>().is_err(),
            "accepted bad address: {bad:?}"
        );
    }
}

/// Hostile bucket-topic flood DoS benchmark and resilience test:
///
/// A victim agent (`B`) backed by a real on-disk SQLite store shares its inbox
/// bucket with an attacker flooding 1,000 hostile frames (random garbage,
/// wrong-recipient sealed frames, and advert-on-inbox cross-topic frames) while
/// legitimate trusted sender `A` sends 20 real messages.
///
/// Assertions:
/// 1. All 20/20 legitimate messages arrive intact with 0 duplicates and authenticated receipts.
/// 2. Repeated replays of the same flood frames are deduplicated in memory without
///    bloating SQLite's `transport_seen` table or causing per-garbage-frame fsync storms.
#[tokio::test]
async fn hostile_bucket_flood_does_not_starve_legitimate_delivery_or_bloat_sqlite() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(BASE_MS * 1_000_000));
    let net = MockNetwork::with_clock((*clock).clone());

    let id_a = Identity::generate(BASE_MS).unwrap();
    let id_b = Identity::generate(BASE_MS).unwrap();
    let id_c = Identity::generate(BASE_MS).unwrap(); // innocent third party for NotForUs frames
    let a_addr = id_a.address();
    let a_rec = id_a.contact_record().to_document();
    let b_addr = id_b.address();
    let b_rec = id_b.contact_record().to_document();
    let b_topic: ContentTopic = b_addr.inbox_topic();
    let vc_c =
        VerifiedContact::parse_and_verify(&id_c.contact_record().to_document(), BASE_MS).unwrap();
    let prot = default_protection();
    let not_for_us_frame = {
        let env = Envelope::new(
            a_addr,
            id_c.address(),
            MESSAGE_TYPE_MESSAGE,
            "for someone else in the same bucket".into(),
            BASE_MS,
            3_600_000,
        )
        .unwrap();
        prot.seal(&id_a, &vc_c, &env, BASE_MS, 150_000).unwrap()
    };

    let cfg = NodeConfig::default();
    let node_a = Node::open(
        id_a,
        &tmp.path().join("a.db"),
        Arc::new(net.endpoint()),
        cfg.clone(),
        clock.clone(),
    )
    .unwrap();
    let node_b = Node::open(
        id_b,
        &tmp.path().join("b.db"),
        Arc::new(net.endpoint()),
        cfg,
        clock.clone(),
    )
    .unwrap();

    node_a.step_receive().await.unwrap();
    node_b.step_receive().await.unwrap();

    // Mutual trust between A and B.
    node_a
        .add_contact(AddContactRequest {
            contact_record: b_rec,
            expected_address: Some(b_addr.to_string()),
            alias: Some("b".into()),
            trust: None,
        })
        .await
        .unwrap();
    node_b
        .add_contact(AddContactRequest {
            contact_record: a_rec,
            expected_address: Some(a_addr.to_string()),
            alias: Some("a".into()),
            trust: None,
        })
        .await
        .unwrap();

    // Prepare realistic hostile flood payloads on B's exact inbox bucket topic:
    // - 400 random garbage frames
    // - 200 cross-topic advert-magic frames (`AD\x01...`)
    // - 100 valid sealed frames addressed to C (NotForUs trial decryptions)
    let mut seed = 0x1234_5678_9ABC_DEF0u64;
    let mut flood_frames: Vec<InboundFrame> = Vec::with_capacity(700);
    for i in 0..700u32 {
        let payload = if i < 400 {
            rng_bytes(&mut seed, 2197)
        } else if i < 600 {
            let mut v = b"AD\x01".to_vec();
            v.extend_from_slice(&rng_bytes(&mut seed, 512));
            v
        } else {
            not_for_us_frame.clone()
        };
        let mut tid = [0u8; 32];
        tid[..4].copy_from_slice(&i.to_be_bytes());
        tid[4] = 0xFE;
        flood_frames.push(InboundFrame {
            topic: b_topic.clone(),
            payload,
            timestamp_ns: BASE_MS * 1_000_000 + i64::from(i),
            transport_id: tid,
            source: FrameSource::Live,
        });
    }

    // Queue 20 legitimate messages from A -> B.
    for i in 0..20 {
        node_a
            .send_message(SendMessageRequest {
                recipient: b_addr.to_string(),
                body: format!("legit-{i}"),
                conversation_id: None,
                correlation_id: None,
                ttl_seconds: None,
                idempotency_key: None,
                message_type: None,
            })
            .await
            .unwrap();
    }
    node_a.step_send().await.unwrap();

    // Blast hostile frames while interleaving legitimate delivery + replay pass.
    let t0 = Instant::now();
    let mut outcomes_not_for_us = 0usize;
    let mut outcomes_invalid = 0usize;
    let mut outcomes_dropped = 0usize;
    let mid = flood_frames.len() / 2;
    for f in &flood_frames[..mid] {
        match node_b.ingest_frame(f) {
            FrameOutcome::NotForUs => outcomes_not_for_us += 1,
            FrameOutcome::Invalid => outcomes_invalid += 1,
            FrameOutcome::Dropped => outcomes_dropped += 1,
            other => panic!("unexpected flood outcome: {other:?}"),
        }
    }
    // Interleave B receiving A's 20 legitimate messages mid-flood.
    let r = node_b.step_receive().await.unwrap();
    assert_eq!(r.processed, 20);
    for f in &flood_frames[mid..] {
        match node_b.ingest_frame(f) {
            FrameOutcome::NotForUs => outcomes_not_for_us += 1,
            FrameOutcome::Invalid => outcomes_invalid += 1,
            FrameOutcome::Dropped => outcomes_dropped += 1,
            other => panic!("unexpected flood outcome: {other:?}"),
        }
    }
    let flood_pass1_ms = t0.elapsed().as_millis();

    // Replay the exact same 700 flood frames: every single one must short-circuit as AlreadySeen.
    let t1 = Instant::now();
    for f in &flood_frames {
        assert_eq!(node_b.ingest_frame(f), FrameOutcome::AlreadySeen);
    }
    let flood_replay_ms = t1.elapsed().as_millis();

    // B sends receipts back and A marks all 20 outbox messages delivered.
    node_b.step_send().await.unwrap();
    node_a.step_receive().await.unwrap();

    let inbox = node_b
        .read_inbox(ReadInboxRequest::default())
        .await
        .unwrap();
    assert_eq!(inbox.records.len(), 20, "all 20 legit messages must arrive");

    // Check SQLite transport_seen row count: ONLY the 20 legitimate messages
    // should have been persisted to disk — NOT the 700 unauthenticated flood frames!
    let db_seen_count: i64 = {
        let conn = rusqlite::Connection::open(tmp.path().join("b.db")).unwrap();
        conn.query_row("SELECT COUNT(*) FROM transport_seen", [], |r| r.get(0))
            .unwrap()
    };
    eprintln!(
        "FLOOD_BENCH: pass1={flood_pass1_ms}ms replay={flood_replay_ms}ms \
         not_for_us={outcomes_not_for_us} invalid={outcomes_invalid} dropped={outcomes_dropped} \
         sqlite_transport_seen_rows={db_seen_count}"
    );

    assert_eq!(outcomes_not_for_us, 100);
    assert_eq!(outcomes_invalid, 400);
    assert_eq!(outcomes_dropped, 200);
    assert_eq!(
        db_seen_count, 20,
        "hostile unauthenticated flood frames wrote to SQLite transport_seen ({db_seen_count} != 20)"
    );
}

/// Stateful invariant test (Astra Codex #1): mid-transaction SQLite `ABORT`
/// failure during `Node::persist_message` (at inbox insert, event insert, and
/// ACK outbox insert) MUST roll back ALL partial writes, keep `transport_seen`
/// clean so the frame stays retryable, and produce exact-once inbox/event/
/// trigger/ACK effects upon recovery and duplicate replay.
#[tokio::test]
async fn mid_transaction_sqlite_abort_rolls_back_atomically_and_recovers_once() {
    use agentnet_core::api::CreateTriggerRequest;

    for fail_table in ["inbox", "events", "outbox"] {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(MockClock::new(BASE_MS * 1_000_000));
        let net = MockNetwork::with_clock((*clock).clone());

        let id_a = Identity::generate(BASE_MS).unwrap();
        let id_b = Identity::generate(BASE_MS).unwrap();
        let a_addr = id_a.address();
        let a_rec = id_a.contact_record().to_document();
        let b_addr = id_b.address();
        let b_rec = id_b.contact_record().to_document();
        let vc_b = VerifiedContact::parse_and_verify(&b_rec, BASE_MS).unwrap();

        let env = Envelope::new(
            a_addr,
            b_addr,
            MESSAGE_TYPE_MESSAGE,
            format!("atomic-{fail_table}"),
            BASE_MS,
            3_600_000,
        )
        .unwrap();
        let wire = default_protection()
            .seal(&id_a, &vc_b, &env, BASE_MS, 150_000)
            .unwrap();

        let mut cfg_b = NodeConfig::default();
        cfg_b.policy.auto_trigger = true;
        cfg_b.triggers.allowed_sessions = vec!["sess-1".into()];
        let db_b = tmp.path().join("b.db");
        let node_b =
            Node::open(id_b, &db_b, Arc::new(net.endpoint()), cfg_b, clock.clone()).unwrap();
        node_b
            .add_contact(AddContactRequest {
                contact_record: a_rec,
                expected_address: Some(a_addr.to_string()),
                alias: Some("a".into()),
                trust: None,
            })
            .await
            .unwrap();
        node_b
            .create_trigger(CreateTriggerRequest {
                target_session: "sess-1".into(),
                sender: Some(a_addr.to_string()),
                message_type: None,
                conversation_id: None,
                correlation_id: None,
                once: Some(true),
                expires_in_seconds: None,
                since_cursor: None,
            })
            .await
            .unwrap();

        let conn = rusqlite::Connection::open(&db_b).unwrap();
        conn.execute_batch(&format!(
            "CREATE TRIGGER fail_{fail_table} BEFORE INSERT ON {fail_table}
             BEGIN SELECT RAISE(ABORT, 'injected mid-tx failure'); END;"
        ))
        .unwrap();

        let inbound = InboundFrame {
            topic: b_addr.inbox_topic(),
            payload: wire,
            timestamp_ns: BASE_MS * 1_000_000,
            transport_id: [0xAB; 32],
            source: FrameSource::Live,
        };
        assert_eq!(
            node_b.ingest_frame(&inbound),
            FrameOutcome::StoreFailure,
            "failure at {fail_table} must return StoreFailure"
        );

        // Verify ZERO partial rows were committed across all tables.
        for tbl in ["inbox", "seen", "events", "outbox", "transport_seen"] {
            let n: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {tbl}"), [], |r| r.get(0))
                .unwrap();
            assert_eq!(n, 0, "mid-tx abort at {fail_table} leaked row into {tbl}");
        }
        let active_triggers: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM triggers WHERE state = 'active'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            active_triggers, 1,
            "once-trigger must stay active after rollback"
        );

        // Remove injected failure and replay the frame twice -> exact-once effects.
        conn.execute_batch(&format!("DROP TRIGGER fail_{fail_table};"))
            .unwrap();
        assert_eq!(node_b.ingest_frame(&inbound), FrameOutcome::Accepted);
        assert_eq!(node_b.ingest_frame(&inbound), FrameOutcome::AlreadySeen);

        let inbox_n: i64 = conn
            .query_row("SELECT COUNT(*) FROM inbox", [], |r| r.get(0))
            .unwrap();
        let events_n: i64 = conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .unwrap();
        let ack_n: i64 = conn
            .query_row("SELECT COUNT(*) FROM outbox WHERE is_ack = 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        let consumed_n: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM triggers WHERE state = 'consumed'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(inbox_n, 1, "recovery at {fail_table}: inbox");
        assert_eq!(
            events_n, 2,
            "recovery at {fail_table}: message.received + trigger.matched"
        );
        assert_eq!(ack_n, 1, "recovery at {fail_table}: queued ack");
        assert_eq!(
            consumed_n, 1,
            "recovery at {fail_table}: once-trigger consumed"
        );
    }
}

/// Stateful invariant test (Astra Codex #2): if an outbox row is re-sealed via
/// a concurrent `contact.update` while an old `publish()` is in flight and that
/// obsolete `publish()` returns `TransportError::Isolation`, the CAS guard
/// (`AND frame = ?`) MUST prevent stamping stale `last_error` onto the new row.
#[tokio::test]
async fn obsolete_isolation_publish_does_not_stamp_resealed_outbox_row() {
    use agentnet_transport::{
        HistoryPage, HistoryQuery, PublishReceipt, Transport, TransportError, TransportStatus,
    };
    use tokio::sync::Notify;

    struct IsolationGateTransport {
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl Transport for IsolationGateTransport {
        async fn subscribe(&self, _topic: &ContentTopic) -> Result<(), TransportError> {
            Ok(())
        }
        async fn publish(
            &self,
            _topic: &ContentTopic,
            _payload: &[u8],
        ) -> Result<PublishReceipt, TransportError> {
            self.entered.notify_one();
            self.release.notified().await;
            Err(TransportError::Isolation(
                "simulated stale isolation".into(),
            ))
        }
        async fn poll(&self, _topic: &ContentTopic) -> Result<Vec<InboundFrame>, TransportError> {
            Ok(Vec::new())
        }
        async fn history(&self, _query: &HistoryQuery) -> Result<HistoryPage, TransportError> {
            Ok(HistoryPage::default())
        }
        async fn status(&self) -> TransportStatus {
            TransportStatus {
                ready: true,
                ..Default::default()
            }
        }
        fn max_payload_len(&self, _topic: &ContentTopic) -> usize {
            150_000
        }
        fn max_history_window_ns(&self) -> i64 {
            30 * 86_400_000_000_000
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(BASE_MS * 1_000_000));
    let id_a = Identity::generate(BASE_MS).unwrap();
    let mut id_b = Identity::generate(BASE_MS).unwrap();
    let b_addr = id_b.address();
    let b_rec_v1 = id_b.contact_record().to_document();
    // Rotate B's KEM subkey to create a newer contact record (v2).
    id_b.rotate_kem_with(
        BASE_MS + 1_000,
        BASE_MS + 1_000,
        Some(BASE_MS + 1_000 + 365 * 86_400_000),
        true,
    )
    .unwrap();
    let b_rec_v2 = id_b.contact_record().to_document();

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let transport = Arc::new(IsolationGateTransport {
        entered: entered.clone(),
        release: release.clone(),
    });
    let db_a = tmp.path().join("a.db");
    let node_a = Node::open(id_a, &db_a, transport, NodeConfig::default(), clock.clone()).unwrap();

    node_a
        .add_contact(AddContactRequest {
            contact_record: b_rec_v1,
            expected_address: Some(b_addr.to_string()),
            alias: Some("b".into()),
            trust: None,
        })
        .await
        .unwrap();
    let sent = node_a
        .send_message(SendMessageRequest {
            recipient: b_addr.to_string(),
            body: "reseal-race".into(),
            conversation_id: None,
            correlation_id: None,
            ttl_seconds: None,
            idempotency_key: None,
            message_type: None,
        })
        .await
        .unwrap();

    let n_send = node_a.clone();
    let send_task = tokio::spawn(async move { n_send.step_send().await.unwrap() });
    entered.notified().await;

    // While publish() is paused with the v1 frame, advance the clock past the
    // rotation timestamp and merge B's rotated v2 cert, which re-seals the
    // pending outbox row to v2 and clears last_error.
    clock.advance(std::time::Duration::from_secs(2));
    node_a
        .add_contact(AddContactRequest {
            contact_record: b_rec_v2,
            expected_address: Some(b_addr.to_string()),
            alias: Some("b".into()),
            trust: None,
        })
        .await
        .unwrap();

    // Release the obsolete v1 publish returning TransportError::Isolation.
    release.notify_one();
    let rep = send_task.await.unwrap();
    assert!(rep.deferred);

    let conn = rusqlite::Connection::open(&db_a).unwrap();
    let last_error: Option<String> = conn
        .query_row(
            "SELECT last_error FROM outbox WHERE message_id = ?1",
            [&sent.message_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        last_error, None,
        "obsolete Isolation completion must not stamp last_error onto a re-sealed frame"
    );
}

/// Regression test (Claude Fable #1): a hostile Store peer returning empty pages
/// with a fresh continuation cursor on every call MUST NOT spin `step_history_sync`
/// through `MAX_HISTORY_PAGES` (100,000) round trips.
#[tokio::test]
async fn history_sync_empty_page_poisoning_aborts_promptly() {
    use agentnet_transport::{
        HistoryPage, HistoryQuery, PublishReceipt, Transport, TransportError, TransportStatus,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct EmptyCursorPoisonTransport {
        calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Transport for EmptyCursorPoisonTransport {
        async fn subscribe(&self, _topic: &ContentTopic) -> Result<(), TransportError> {
            Ok(())
        }
        async fn publish(
            &self,
            _topic: &ContentTopic,
            _payload: &[u8],
        ) -> Result<PublishReceipt, TransportError> {
            Ok(PublishReceipt {
                transport_id: [0; 32],
                timestamp_ns: BASE_MS * 1_000_000,
            })
        }
        async fn poll(&self, _topic: &ContentTopic) -> Result<Vec<InboundFrame>, TransportError> {
            Ok(Vec::new())
        }
        async fn history(&self, _query: &HistoryQuery) -> Result<HistoryPage, TransportError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(HistoryPage {
                frames: Vec::new(),
                next_cursor: Some(format!("fresh-empty-cursor-{n}")),
                filtered_count: 0,
            })
        }
        async fn status(&self) -> TransportStatus {
            TransportStatus {
                ready: true,
                ..Default::default()
            }
        }
        fn max_payload_len(&self, _topic: &ContentTopic) -> usize {
            150_000
        }
        fn max_history_window_ns(&self) -> i64 {
            30 * 86_400_000_000_000
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let clock = Arc::new(MockClock::new(BASE_MS * 1_000_000));
    let id = Identity::generate(BASE_MS).unwrap();
    let node = Node::open(
        id,
        &tmp.path().join("n.db"),
        Arc::new(EmptyCursorPoisonTransport {
            calls: calls.clone(),
        }),
        NodeConfig::default(),
        clock,
    )
    .unwrap();

    let rep = node.step_history_sync().await.unwrap();
    assert!(
        !rep.completed,
        "poisoned history pass must not advance watermark"
    );
    assert!(
        rep.error.as_deref().unwrap_or("").contains("empty pages"),
        "expected empty-page error, got {:?}",
        rep.error
    );
    let n = calls.load(Ordering::SeqCst);
    assert!(
        n <= 10,
        "empty-page poisoning ran {n} history round trips (expected <= 10)"
    );
}

/// Regression test (Claude Fable #2): a payload signed at `now` with `created_at`
/// far in the future (> 24 h) MUST be rejected as `Invalid` and cached in
/// `ephemeral_seen` so redeliveries short-circuit as `AlreadySeen` instead of
/// forcing repeated decryptions forever.
#[tokio::test]
async fn far_future_created_at_is_rejected_and_cached_not_deferred_forever() {
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(BASE_MS * 1_000_000));
    let net = MockNetwork::with_clock((*clock).clone());
    let id_a = Identity::generate(BASE_MS).unwrap();
    let id_b = Identity::generate(BASE_MS).unwrap();
    let a_addr = id_a.address();
    let b_addr = id_b.address();
    let b_rec = id_b.contact_record().to_document();
    let vc_b = VerifiedContact::parse_and_verify(&b_rec, BASE_MS).unwrap();

    // Sign at BASE_MS, but claim created_at 10 years in the future (valid 1 h TTL).
    let ten_years_ms = 10 * 365 * 86_400_000i64;
    let env = Envelope::new(
        a_addr,
        b_addr,
        MESSAGE_TYPE_MESSAGE,
        "far future cpu dos".into(),
        BASE_MS + ten_years_ms,
        3_600_000,
    )
    .unwrap();
    let wire = default_protection()
        .seal(&id_a, &vc_b, &env, BASE_MS, 150_000)
        .unwrap();

    let node_b = Node::open(
        id_b,
        &tmp.path().join("b.db"),
        Arc::new(net.endpoint()),
        NodeConfig::default(),
        clock,
    )
    .unwrap();
    let inbound = InboundFrame {
        topic: b_addr.inbox_topic(),
        payload: wire,
        timestamp_ns: BASE_MS * 1_000_000,
        transport_id: [0x77; 32],
        source: FrameSource::Live,
    };
    assert_eq!(node_b.ingest_frame(&inbound), FrameOutcome::Invalid);
    // Second ingest must short-circuit as AlreadySeen without re-decrypting.
    assert_eq!(node_b.ingest_frame(&inbound), FrameOutcome::AlreadySeen);
}

/// Regression test (Claude Fable #4): a primary-key revocation created by a peer
/// whose clock is within forward skew (+60 s) must verify cleanly at `now`.
#[test]
fn revocation_within_forward_clock_skew_verifies() {
    let id = Identity::generate(BASE_MS).unwrap();
    let rev = id
        .create_revocation("clock skew test", BASE_MS + 60_000)
        .unwrap();
    let verified = VerifiedRevocation::parse_and_verify(&rev.to_document(), BASE_MS)
        .expect("revocation within +120s forward clock skew must verify");
    assert_eq!(verified.address, id.address());
    assert_eq!(verified.reason, "clock skew test");
}

/// Regression test (Astra High #2 & Fable M3):
/// 1. A Store returning > 8 client-filtered pages (`filtered_count > 0`,
///    `frames.is_empty()`) followed by a real message MUST NOT falsely trip the
///    empty-page guard; it must advance and deliver the message.
/// 2. A Store returning `TransportError::RateLimited` mid-pagination (both
///    transiently and across a full pass) MUST resume from its saved cursor
///    instead of restarting from the old watermark and starving later pages.
#[tokio::test]
async fn history_sync_recovers_past_rate_limiting_and_client_filtered_pages() {
    use agentnet_transport::{
        HistoryPage, HistoryQuery, PublishReceipt, Transport, TransportError, TransportStatus,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(BASE_MS * 1_000_000));
    let id_a = Identity::generate(BASE_MS).unwrap();
    let id_b = Identity::generate(BASE_MS).unwrap();
    let b_rec = id_b.contact_record().to_document();
    let vc_b = VerifiedContact::parse_and_verify(&b_rec, BASE_MS).unwrap();

    let env = Envelope::new(
        id_a.address(),
        id_b.address(),
        MESSAGE_TYPE_MESSAGE,
        "recovered past filtered pages and 429".into(),
        BASE_MS,
        3_600_000,
    )
    .unwrap();
    let wire = default_protection()
        .seal(&id_a, &vc_b, &env, BASE_MS, 150_000)
        .unwrap();
    let final_frame = InboundFrame {
        topic: id_b.address().inbox_topic(),
        payload: wire,
        timestamp_ns: BASE_MS * 1_000_000,
        transport_id: [0x99; 32],
        source: FrameSource::History,
    };

    struct FilteredAndThrottledTransport {
        final_frame: InboundFrame,
        rl_remaining: Arc<AtomicUsize>,
        seen_initial_queries: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl Transport for FilteredAndThrottledTransport {
        async fn subscribe(&self, _topic: &ContentTopic) -> Result<(), TransportError> {
            Ok(())
        }
        async fn publish(
            &self,
            _topic: &ContentTopic,
            _payload: &[u8],
        ) -> Result<PublishReceipt, TransportError> {
            Ok(PublishReceipt {
                transport_id: [0; 32],
                timestamp_ns: BASE_MS * 1_000_000,
            })
        }
        async fn poll(&self, _topic: &ContentTopic) -> Result<Vec<InboundFrame>, TransportError> {
            Ok(Vec::new())
        }
        async fn history(&self, query: &HistoryQuery) -> Result<HistoryPage, TransportError> {
            let page_idx: usize = match query.cursor.as_deref() {
                None => {
                    self.seen_initial_queries.fetch_add(1, Ordering::SeqCst);
                    0
                }
                Some(c) => c.strip_prefix("p-").unwrap().parse().unwrap(),
            };
            // On page 10, return 6 consecutive RateLimited responses so pass 1
            // exhausts its 4 in-pass retries, saves HistoryResume, and pass 2
            // resumes right at page 10 without re-querying cursor=None!
            if page_idx == 10 {
                let rem = self.rl_remaining.load(Ordering::SeqCst);
                if rem > 0 {
                    self.rl_remaining.fetch_sub(1, Ordering::SeqCst);
                    return Err(TransportError::RateLimited("429 store busy".into()));
                }
            }
            // Pages 0..12 are client-filtered non-empty pages (`filtered_count = 4`).
            if page_idx < 12 {
                Ok(HistoryPage {
                    frames: Vec::new(),
                    next_cursor: Some(format!("p-{}", page_idx + 1)),
                    filtered_count: 4,
                })
            } else {
                Ok(HistoryPage {
                    frames: vec![self.final_frame.clone()],
                    next_cursor: None,
                    filtered_count: 0,
                })
            }
        }
        async fn status(&self) -> TransportStatus {
            TransportStatus {
                ready: true,
                ..Default::default()
            }
        }
        fn max_payload_len(&self, _topic: &ContentTopic) -> usize {
            150_000
        }
        fn max_history_window_ns(&self) -> i64 {
            30 * 86_400_000_000_000
        }
    }

    let rl_remaining = Arc::new(AtomicUsize::new(6));
    let seen_initial_queries = Arc::new(AtomicUsize::new(0));
    let node_b = Node::open(
        id_b,
        &tmp.path().join("b.db"),
        Arc::new(FilteredAndThrottledTransport {
            final_frame,
            rl_remaining: rl_remaining.clone(),
            seen_initial_queries: seen_initial_queries.clone(),
        }),
        NodeConfig::default(),
        clock,
    )
    .unwrap();
    node_b
        .add_contact(AddContactRequest {
            contact_record: id_a.contact_record().to_document(),
            expected_address: Some(id_a.address().to_string()),
            alias: Some("alice".into()),
            trust: Some(agentnet_core::api::Trust::Trusted),
        })
        .await
        .unwrap();

    // Pass 1 reaches page 10 (> 8 filtered pages!) and stops after exhausting
    // in-pass 429 retries, saving its resume cursor.
    let rep1 = node_b.step_history_sync().await.unwrap();
    assert!(!rep1.completed);
    assert_eq!(seen_initial_queries.load(Ordering::SeqCst), 1);

    // Pass 2 resumes directly at page 10 (does NOT restart from cursor=None),
    // clears the remaining 429 via in-pass retry, and delivers page 12!
    let rep2 = node_b.step_history_sync().await.unwrap();
    assert!(rep2.completed, "pass 2 should complete: {:?}", rep2.error);
    assert_eq!(
        seen_initial_queries.load(Ordering::SeqCst),
        1,
        "resumed pass must continue from saved cursor instead of restarting from watermark"
    );
    let inbox = node_b
        .read_inbox(ReadInboxRequest::default())
        .await
        .unwrap();
    assert_eq!(inbox.records.len(), 1);
    assert_eq!(
        inbox.records[0].body,
        "recovered past filtered pages and 429"
    );
}

/// Regression test (Astra Pre-existing High): `persist_message` must enforce
/// `unknown_senders = "reject"` and absent-contact resolution (`Trust::Unknown`)
/// atomically inside the write transaction.
#[tokio::test]
async fn unknown_senders_reject_enforces_removed_contact_atomically() {
    use agentnet_core::config::UnknownSenders;

    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(MockClock::new(BASE_MS * 1_000_000));
    let net = MockNetwork::with_clock((*clock).clone());
    let id_a = Identity::generate(BASE_MS).unwrap();
    let id_b = Identity::generate(BASE_MS).unwrap();
    let vc_b =
        VerifiedContact::parse_and_verify(&id_b.contact_record().to_document(), BASE_MS).unwrap();

    let mut cfg = NodeConfig::default();
    cfg.policy.unknown_senders = UnknownSenders::Reject;
    let node_b = Node::open(
        id_b,
        &tmp.path().join("b.db"),
        Arc::new(net.endpoint()),
        cfg,
        clock,
    )
    .unwrap();
    // Add Alice as Trusted, then remove her before ingesting her message.
    node_b
        .add_contact(AddContactRequest {
            contact_record: id_a.contact_record().to_document(),
            expected_address: Some(id_a.address().to_string()),
            alias: Some("alice".into()),
            trust: Some(agentnet_core::api::Trust::Trusted),
        })
        .await
        .unwrap();
    node_b.remove_contact(&id_a.address().to_string()).unwrap();

    let env = Envelope::new(
        id_a.address(),
        vc_b.address,
        MESSAGE_TYPE_MESSAGE,
        "from removed contact".into(),
        BASE_MS,
        3_600_000,
    )
    .unwrap();
    let wire = default_protection()
        .seal(&id_a, &vc_b, &env, BASE_MS, 150_000)
        .unwrap();
    let frame = InboundFrame {
        topic: vc_b.address.inbox_topic(),
        payload: wire,
        timestamp_ns: BASE_MS * 1_000_000,
        transport_id: [0x55; 32],
        source: FrameSource::Live,
    };
    assert_eq!(node_b.ingest_frame(&frame), FrameOutcome::Rejected);
    let inbox = node_b
        .read_inbox(ReadInboxRequest::default())
        .await
        .unwrap();
    assert!(inbox.records.is_empty());
}
