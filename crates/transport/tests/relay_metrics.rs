#![cfg(feature = "waku-native")]

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use elipsis_transport::waku_native::{
    NativeRelayConfig, NativeWakuConfig, NativeWakuRelay, NativeWakuTransport, RelayMetricsConfig,
};
use elipsis_transport::{ContentTopic, HistoryQuery, Transport, TransportError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn raw_http(addr: SocketAddr, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).await.expect("connect metrics");
    stream.write_all(req).await.expect("write http request");
    stream.flush().await.expect("flush http request");
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf))
        .await
        .expect("read http response timeout")
        .expect("read http response");
    String::from_utf8(buf).expect("valid utf-8 http response")
}

fn split_http(resp: &str) -> (&str, &str, &str) {
    let (head, body) = resp
        .split_once("\r\n\r\n")
        .expect("HTTP response must contain CRLF CRLF");
    let status_line = head.lines().next().unwrap_or("");
    (status_line, head, body)
}

fn parse_prom_metric(body: &str, name: &str) -> u64 {
    for line in body.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if k == name {
                return v.parse::<u64>().expect("numeric prometheus metric");
            }
        }
    }
    panic!("metric `{name}` not found in:\n{body}");
}

async fn wait_ready(t: &NativeWakuTransport, timeout: Duration) {
    let start = Instant::now();
    loop {
        if t.status().await.ready {
            return;
        }
        assert!(start.elapsed() < timeout, "transport never became ready");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn non_loopback_metrics_bind_is_refused_without_opt_in() {
    let err = match NativeWakuRelay::start_with_metrics(
        NativeRelayConfig {
            listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
            ..Default::default()
        },
        Some(RelayMetricsConfig {
            listen: "0.0.0.0:0".parse().unwrap(),
            allow_non_loopback: false,
        }),
    )
    .await
    {
        Ok(_) => panic!("non-loopback metrics bind must fail closed"),
        Err(e) => e,
    };
    assert!(
        matches!(err, TransportError::Isolation(_)),
        "expected Isolation error, got {err:?}"
    );
}

#[tokio::test]
async fn healthz_metrics_counters_rate_limit_errors_and_clean_shutdown() {
    // Low retention_capacity (4) so we also verify store_evictions_total increments.
    let relay = NativeWakuRelay::start_with_metrics(
        NativeRelayConfig {
            listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
            retention_capacity: 4,
            ..Default::default()
        },
        Some(RelayMetricsConfig::loopback("127.0.0.1:0".parse().unwrap())),
    )
    .await
    .unwrap();
    let metrics_addr = relay.metrics_addr().expect("metrics server must be bound");
    let relay_maddr = relay.multiaddrs()[0].clone();
    let expected_peer_id = relay.peer_id().to_string();

    // 1. Initial /healthz check.
    let resp = raw_http(
        metrics_addr,
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let (status, head, body) = split_http(&resp);
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert!(head.contains("Content-Type: application/json"));
    let v: serde_json::Value = serde_json::from_str(body).expect("valid healthz json");
    assert_eq!(v["status"], "ok");
    assert_eq!(v["peer_id"], expected_peer_id);
    assert_eq!(v["connected_peers"], 0);
    assert_eq!(v["store_rows"], 0);
    assert!(v["uptime_seconds"].as_u64().is_some());

    // 2. HTTP error handling: 404, 405, and oversized request (>4 KiB).
    let not_found = raw_http(
        metrics_addr,
        b"GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let (st404, _, _) = split_http(&not_found);
    assert_eq!(st404, "HTTP/1.1 404 Not Found");

    let method_na = raw_http(
        metrics_addr,
        b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    let (st405, head405, _) = split_http(&method_na);
    assert_eq!(st405, "HTTP/1.1 405 Method Not Allowed");
    assert!(head405.contains("Allow: GET"));

    let mut oversized = b"GET /metrics HTTP/1.1\r\nX-Pad: ".to_vec();
    oversized.extend(std::iter::repeat_n(b'A', 5000));
    oversized.extend_from_slice(b"\r\n\r\n");
    let too_big = raw_http(metrics_addr, &oversized).await;
    let (st431, _, _) = split_http(&too_big);
    assert_eq!(st431, "HTTP/1.1 431 Request Header Fields Too Large");

    // 3. Connect client, publish 6 frames (exceeding retention_capacity=4 -> evictions >= 2).
    let client = NativeWakuTransport::start(NativeWakuConfig {
        static_peers: vec![relay_maddr],
        redial_interval: Duration::from_millis(250),
        ..Default::default()
    })
    .await
    .unwrap();
    wait_ready(&client, Duration::from_secs(10)).await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    let topic = ContentTopic::new("/elipsis/1/inbox-metrics/proto").unwrap();
    let mut min_ts = i64::MAX;
    let mut max_ts = i64::MIN;
    for i in 0..6u32 {
        let rec = client
            .publish(&topic, format!("metrics-msg-{i}").as_bytes())
            .await
            .unwrap();
        min_ts = min_ts.min(rec.timestamp_ns);
        max_ts = max_ts.max(rec.timestamp_ns);
    }
    tokio::time::sleep(Duration::from_millis(400)).await;

    // 4. Issue 1 normal Store v3 query first, then 90 rapid sequential Store queries
    //    (staying within libp2p's concurrent-stream cap) to exceed PEER_STORE_BURST (64)
    //    and trigger real 429 rate-limit rejections on the relay.
    let q = HistoryQuery {
        topic: topic.clone(),
        start_ns: min_ts - 5_000_000_000,
        end_ns: max_ts + 5_000_000_000,
        cursor: None,
        limit: 10,
    };
    let page = client.history(&q).await.unwrap();
    assert_eq!(page.frames.len(), 4);

    let mut had_rate_limit_err = false;
    for _ in 0..90 {
        if let Err(err) = client.history(&q).await {
            if err.to_string().contains("429") || err.to_string().contains("rate limit") {
                had_rate_limit_err = true;
            }
        }
    }
    assert!(
        had_rate_limit_err,
        "90 rapid Store v3 queries must exceed burst=64 and trigger 429"
    );

    // 5. Scrape /metrics and validate Prometheus format + incremented counters/gauges.
    let prom_resp = raw_http(
        metrics_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let (st_prom, head_prom, body_prom) = split_http(&prom_resp);
    assert_eq!(st_prom, "HTTP/1.1 200 OK");
    assert!(head_prom.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8"));
    for required_header in [
        "# HELP elipsis_relay_connected_peers ",
        "# TYPE elipsis_relay_connected_peers gauge",
        "# HELP elipsis_relay_gossipsub_frames_total ",
        "# TYPE elipsis_relay_gossipsub_frames_total counter",
        "# HELP elipsis_relay_gossipsub_rate_limited_total ",
        "# TYPE elipsis_relay_gossipsub_rate_limited_total counter",
        "# HELP elipsis_relay_store_queries_total ",
        "# TYPE elipsis_relay_store_queries_total counter",
        "# HELP elipsis_relay_store_rate_limited_total ",
        "# TYPE elipsis_relay_store_rate_limited_total counter",
        "# HELP elipsis_relay_store_rows ",
        "# TYPE elipsis_relay_store_rows gauge",
        "# HELP elipsis_relay_store_bytes ",
        "# TYPE elipsis_relay_store_bytes gauge",
        "# HELP elipsis_relay_store_evictions_total ",
        "# TYPE elipsis_relay_store_evictions_total counter",
        "# HELP elipsis_relay_uptime_seconds ",
        "# TYPE elipsis_relay_uptime_seconds gauge",
    ] {
        assert!(
            body_prom.contains(required_header),
            "missing `{required_header}` in /metrics:\n{body_prom}"
        );
    }

    assert_eq!(
        parse_prom_metric(body_prom, "elipsis_relay_connected_peers"),
        1
    );
    assert_eq!(
        parse_prom_metric(body_prom, "elipsis_relay_gossipsub_frames_total"),
        6
    );
    assert!(
        parse_prom_metric(body_prom, "elipsis_relay_store_queries_total") >= 65,
        "expected >= 65 store queries, got:\n{body_prom}"
    );
    assert!(
        parse_prom_metric(body_prom, "elipsis_relay_store_rate_limited_total") >= 1,
        "expected >= 1 rate-limited store query, got:\n{body_prom}"
    );
    assert_eq!(parse_prom_metric(body_prom, "elipsis_relay_store_rows"), 4);
    assert!(parse_prom_metric(body_prom, "elipsis_relay_store_bytes") > 0);
    assert_eq!(
        parse_prom_metric(body_prom, "elipsis_relay_store_evictions_total"),
        2
    );

    // /healthz reflects live connected_peers and store_rows too.
    let health2 = raw_http(
        metrics_addr,
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let (_, _, h2_body) = split_http(&health2);
    let v2: serde_json::Value = serde_json::from_str(h2_body).unwrap();
    assert_eq!(v2["connected_peers"], 1);
    assert_eq!(v2["store_rows"], 4);

    // 6. Clean shutdown: relay + metrics server exit cleanly and stop listening.
    drop(client);
    relay.shutdown().await;
    assert!(
        TcpStream::connect(metrics_addr).await.is_err(),
        "metrics listener must close after relay shutdown"
    );
}
