//! Live wire-interoperability tests between pure-Rust `NativeWakuTransport`
//! (`rust-libp2p`) and the pinned Nim `wakuorg/nwaku` v0.39.2 node.
//!
//! Run against a local `nwaku` container exposing libp2p TCP on 127.0.0.1:16000
//! and REST on 127.0.0.1:18649:
//! ```sh
//! AGENTNET_NWAKU_INTEROP=1 cargo test -p agentnet-transport --all-features \
//!   --test waku_native_nwaku_interop -- --ignored --nocapture
//! ```

#![cfg(all(feature = "waku-native", feature = "logos-rest"))]

use std::time::{Duration, Instant};

use agentnet_transport::logos_rest::{LogosRestConfig, LogosRestTransport, NetworkMode};
use agentnet_transport::waku_native::{NativeWakuConfig, NativeWakuTransport};
use agentnet_transport::{ContentTopic, FrameSource, HistoryQuery, Transport};

const DEFAULT_PEER: &str =
    "/ip4/127.0.0.1/tcp/16000/p2p/16Uiu2HAm8fsfg223p9wnEDbuYEKrs2dMK4zSPzghoyfpJoCYesLV";
const DEFAULT_REST: &str = "http://127.0.0.1:18649";

fn interop_env() -> Option<(String, String)> {
    if std::env::var("AGENTNET_NWAKU_INTEROP").as_deref() != Ok("1") {
        return None;
    }
    let peer =
        std::env::var("AGENTNET_NWAKU_INTEROP_PEER").unwrap_or_else(|_| DEFAULT_PEER.to_owned());
    let rest =
        std::env::var("AGENTNET_NWAKU_INTEROP_REST").unwrap_or_else(|_| DEFAULT_REST.to_owned());
    Some((peer, rest))
}

async fn wait_ready(t: &NativeWakuTransport, timeout: Duration) {
    let start = Instant::now();
    loop {
        let st = t.status().await;
        if st.ready {
            return;
        }
        assert!(
            start.elapsed() < timeout,
            "NativeWakuTransport did not become ready against nwaku: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
#[ignore = "needs a running nwaku v0.39.2 container: set AGENTNET_NWAKU_INTEROP=1"]
async fn native_rust_client_interoperates_with_real_nwaku_relay_and_store_v3() {
    let Some((peer, rest_url)) = interop_env() else {
        return;
    };

    let native = NativeWakuTransport::start(NativeWakuConfig {
        mode: NetworkMode::Private,
        cluster_id: 66,
        static_peers: vec![peer.clone()],
        redial_interval: Duration::from_millis(500),
        request_timeout: Duration::from_secs(10),
        ..Default::default()
    })
    .await
    .expect("start NativeWakuTransport");

    // 1. Verify TCP + Noise + Yamux + Waku Metadata (/vac/waku/metadata/1.0.0) succeeds against nwaku.
    wait_ready(&native, Duration::from_secs(20)).await;
    // Allow GossipSub subscription exchange between rust-libp2p and nim-libp2p.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // Also attach a second NativeWakuTransport to the same nwaku relay and a REST
    // handle to nwaku itself (public mode so it doesn't audit nwaku's inbound client peers).
    let native2 = NativeWakuTransport::start(NativeWakuConfig {
        mode: NetworkMode::Private,
        cluster_id: 66,
        static_peers: vec![peer.clone()],
        redial_interval: Duration::from_millis(500),
        request_timeout: Duration::from_secs(10),
        ..Default::default()
    })
    .await
    .expect("start second NativeWakuTransport");
    wait_ready(&native2, Duration::from_secs(20)).await;
    tokio::time::sleep(Duration::from_secs(2)).await;

    let nwaku_rest = LogosRestTransport::new(LogosRestConfig {
        node_url: rest_url,
        mode: NetworkMode::Public,
        cluster_id: 66,
        request_timeout: Duration::from_secs(10),
        ..Default::default()
    })
    .expect("build LogosRestTransport to nwaku");

    let topic = ContentTopic::new("/agentnet/1/interop-nwaku/proto").unwrap();
    native.subscribe(&topic).await.unwrap();
    native2.subscribe(&topic).await.unwrap();
    nwaku_rest.subscribe(&topic).await.unwrap();

    // 2. Native Rust -> nwaku (live relay) -> both nwaku REST poll AND native2 GossipSub!
    let payload_from_rust = b"hello from rust-libp2p to nwaku v0.39.2";
    let rec_rust = native.publish(&topic, payload_from_rust).await.unwrap();

    let start = Instant::now();
    let mut got_rest = None;
    let mut got_native2 = None;
    while (got_rest.is_none() || got_native2.is_none()) && start.elapsed() < Duration::from_secs(15)
    {
        if got_rest.is_none() {
            for f in nwaku_rest.poll(&topic).await.unwrap() {
                if f.payload == payload_from_rust {
                    got_rest = Some(f);
                }
            }
        }
        if got_native2.is_none() {
            for f in native2.poll(&topic).await.unwrap() {
                if f.payload == payload_from_rust {
                    got_native2 = Some(f);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let got_rest =
        got_rest.expect("nwaku REST did not receive frame published by NativeWakuTransport");
    assert_eq!(got_rest.transport_id, rec_rust.transport_id);
    let got_native2 =
        got_native2.expect("second NativeWakuTransport did not receive frame relayed via nwaku");
    assert_eq!(got_native2.transport_id, rec_rust.transport_id);

    // 3. nwaku REST publish -> NativeWakuTransport live GossipSub receive!
    let payload_from_nwaku = b"hello from nwaku v0.39.2 to rust-libp2p";
    let rec_nwaku = nwaku_rest
        .publish(&topic, payload_from_nwaku)
        .await
        .unwrap();
    let start = Instant::now();
    let mut got_from_nwaku = None;
    while got_from_nwaku.is_none() && start.elapsed() < Duration::from_secs(15) {
        for f in native.poll(&topic).await.unwrap() {
            if f.payload == payload_from_nwaku {
                got_from_nwaku = Some(f);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let got_from_nwaku =
        got_from_nwaku.expect("NativeWakuTransport did not receive frame published by nwaku");
    assert_eq!(got_from_nwaku.transport_id, rec_nwaku.transport_id);
    assert_eq!(got_from_nwaku.source, FrameSource::Live);

    // 4. NativeWakuTransport Store v3 query (/vac/waku/store-query/3.0.0) directly against nwaku Store!
    tokio::time::sleep(Duration::from_secs(1)).await;
    let min_ts = rec_rust.timestamp_ns.min(rec_nwaku.timestamp_ns) - 5_000_000_000;
    let max_ts = rec_rust.timestamp_ns.max(rec_nwaku.timestamp_ns) + 5_000_000_000;
    let page = native
        .history(&HistoryQuery {
            topic: topic.clone(),
            start_ns: min_ts,
            end_ns: max_ts,
            cursor: None,
            limit: 20,
        })
        .await
        .expect("NativeWakuTransport Store v3 query against nwaku failed");

    let ids: Vec<[u8; 32]> = page.frames.iter().map(|f| f.transport_id).collect();
    assert!(
        ids.contains(&rec_rust.transport_id),
        "nwaku Store v3 missing rust-published frame (got {} frames)",
        page.frames.len()
    );
    assert!(
        ids.contains(&rec_nwaku.transport_id),
        "nwaku Store v3 missing nwaku-published frame (got {} frames)",
        page.frames.len()
    );
    assert_eq!(
        native.metrics().hash_mismatches,
        0,
        "waku_message_hash must match nwaku Store v3 hashes byte-for-byte"
    );
}
