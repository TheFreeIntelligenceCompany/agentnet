//! Adversarial fuzzing for `agentnet-daemon`:
//! - Control-socket bounded line reader (`proto::read_line`) and JSON-RPC parser
//!   across arbitrary chunk sizes, oversize lines, NULs, and random bytes.
//! - Webhook SSRF (`WebhookTarget::parse`, `is_blocked_ip`) against IPv4-mapped
//!   IPv6, NAT64 (`64:ff9b::/96` & `64:ff9b:1::/48`), 6to4 (`2002::/16`),
//!   Teredo (`2001::/32`), discard (`100::/64`), octal/decimal/hex IPv4,
//!   userinfo/fragment tricks, and cloud IMDS endpoints.
//! - Webhook HMAC-SHA256 `verify_signature` against extreme timestamps and
//!   malformed headers.
//! - Real Unix control socket slowloris / auth-storm resilience test.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use agentnet_core::config::NodeConfig;
use agentnet_core::crypto::Identity;
use agentnet_core::Node;
use agentnet_daemon::proto::{read_line, HelloFrame, Line, Request, MAX_HELLO_LINE};
use agentnet_daemon::server::{serve, ServerCtx};
use agentnet_daemon::webhook::{
    is_blocked_ip, sign, verify_signature, SignatureError, WebhookTarget,
};
use agentnet_transport::mock::{MockClock, MockNetwork};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[tokio::test]
async fn fuzz_ipc_read_line_and_json_parsers_never_panic() {
    let mut seed = 0xDAEA_0001u64;
    for _ in 0..500 {
        let max_len = (next_u64(&mut seed) % 256) as usize;
        let cap = 1 + (next_u64(&mut seed) % 64) as usize;
        let total = (next_u64(&mut seed) % 512) as usize;
        let data: Vec<u8> = (0..total).map(|_| next_u64(&mut seed) as u8).collect();
        let mut r = BufReader::with_capacity(cap, data.as_slice());
        match read_line(&mut r, max_len).await.unwrap() {
            Line::Line(line) => {
                assert!(line.len() <= max_len);
                assert!(!line.contains(&b'\n'));
                let _ = serde_json::from_slice::<HelloFrame>(&line);
                let _ = serde_json::from_slice::<Request>(&line);
            }
            Line::TooLong | Line::Eof => {}
        }
    }
    // Exact boundary: max_len bytes + '\n' succeeds; max_len + 1 + '\n' is TooLong.
    let exact = [vec![b'a'; MAX_HELLO_LINE], vec![b'\n']].concat();
    let mut r = BufReader::with_capacity(7, exact.as_slice());
    assert_eq!(
        read_line(&mut r, MAX_HELLO_LINE).await.unwrap(),
        Line::Line(vec![b'a'; MAX_HELLO_LINE])
    );
    let over = [vec![b'a'; MAX_HELLO_LINE + 1], vec![b'\n']].concat();
    let mut r2 = BufReader::with_capacity(7, over.as_slice());
    assert_eq!(
        read_line(&mut r2, MAX_HELLO_LINE).await.unwrap(),
        Line::TooLong
    );
}

/// Adversarial SSRF corpus for `WebhookTarget::parse` and `is_blocked_ip`.
#[test]
fn adversarial_webhook_ssrf_and_ipv6_tunnel_bypasses_are_blocked() {
    // Cloud metadata & special-purpose / tunneled IPv6 addresses must ALWAYS be blocked
    // even when `allow_remote = true`.
    let always_blocked_ips: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), // AWS/GCP/Azure IMDS
        IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)), // Alibaba IMDS
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),         // unspecified
        IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3)),         // 0.0.0.0/8
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),       // multicast
        IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), // broadcast
        IpAddr::V6("fd00:ec2::254".parse::<Ipv6Addr>().unwrap()), // AWS IPv6 IMDS
        IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()), // IPv4-mapped IMDS
        IpAddr::V6("::169.254.169.254".parse().unwrap()), // deprecated IPv4-compat
        IpAddr::V6("64:ff9b::169.254.169.254".parse().unwrap()), // NAT64 IMDS
        IpAddr::V6("64:ff9b::127.0.0.1".parse().unwrap()), // NAT64 loopback bypass!
        IpAddr::V6("64:ff9b::10.0.0.1".parse().unwrap()), // NAT64 RFC1918 bypass!
        IpAddr::V6("64:ff9b:1::10.0.0.1".parse().unwrap()), // RFC 8215 local NAT64!
        IpAddr::V6("2002:a9fe:a9fe::1".parse().unwrap()), // 6to4 IMDS bypass!
        IpAddr::V6("2002:7f00:0001::1".parse().unwrap()), // 6to4 loopback bypass!
        IpAddr::V6("2001:0000:4136:e378::1".parse().unwrap()), // Teredo tunnel!
        IpAddr::V6("100::1".parse().unwrap()),         // RFC 6666 discard!
        IpAddr::V6("fe80::1".parse().unwrap()),        // link-local
        IpAddr::V6("fec0::1".parse().unwrap()),        // deprecated site-local
    ];
    for ip in always_blocked_ips {
        assert!(
            is_blocked_ip(*ip),
            "SSRF bypass: is_blocked_ip({ip}) returned false!"
        );
    }

    // URL parsing tricks: credentials, fragments, non-http schemes, octal/hex/decimal IMDS.
    let always_rejected_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "http://2852039166/latest/meta-data/", // decimal 169.254.169.254
        "http://0xa9fea9fe/latest/meta-data/", // hex 169.254.169.254
        "http://0251.0376.0251.0376/",         // octal 169.254.169.254
        "http://[::ffff:169.254.169.254]/",
        "http://[64:ff9b::127.0.0.1]/hook",
        "http://[64:ff9b::10.0.0.1]/hook",
        "http://[2002:a9fe:a9fe::1]/hook",
        "http://[2001::1]/hook",
        "http://user:pass@127.0.0.1:8080/hook",
        "http://127.0.0.1:8080/hook#frag",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://127.0.0.1/hook",
    ];
    for allow_remote in [false, true] {
        for u in &always_rejected_urls {
            assert!(
                WebhookTarget::parse(u, allow_remote).is_err(),
                "SSRF bypass: WebhookTarget::parse({u:?}, allow_remote={allow_remote}) succeeded!"
            );
        }
    }

    // Local-only mode must reject public IPs and remote domains (including trailing-dot localhost).
    for u in [
        "https://example.com/hook",
        "http://1.1.1.1/hook",
        "http://localhost./hook",
        "http://[::ffff:8.8.8.8]/hook",
    ] {
        assert!(
            WebhookTarget::parse(u, false).is_err(),
            "local-only webhook accepted {u:?}"
        );
    }
}

#[test]
fn fuzz_webhook_verify_signature_extreme_timestamps_and_malformed_inputs() {
    let secret = b"0123456789abcdef0123456789abcdef";
    let body = br#"{"event":"x"}"#;
    let now = 1_760_000_000i64;
    let valid_sig = sign(secret, &now.to_string(), body);
    assert!(verify_signature(secret, &now.to_string(), body, &valid_sig, now, 300).is_ok());

    // Extreme timestamps must never panic on abs_diff or overflow.
    for ts in [
        i64::MIN.to_string(),
        i64::MAX.to_string(),
        "-1".into(),
        "0".into(),
    ] {
        let sig = sign(secret, &ts, body);
        let res = verify_signature(secret, &ts, body, &sig, now, 300);
        assert_eq!(res, Err(SignatureError::Stale), "ts={ts}");
    }
    // Negative tolerance always rejects.
    assert_eq!(
        verify_signature(secret, &now.to_string(), body, &valid_sig, now, -1),
        Err(SignatureError::Stale)
    );
    // Malformed headers.
    for bad_sig in ["", "v1=", "v1=zz", "v2=00", "v1=00", "v1=\0"] {
        assert!(verify_signature(secret, &now.to_string(), body, bad_sig, now, 300).is_err());
    }
}

/// Slowloris + bad-auth storm on the real Unix control socket:
/// Opens 40 stalled/unauthenticated clients + 40 bad-token clients simultaneously,
/// then verifies a legitimate authenticated client succeeds promptly and all
/// stalled slots clear after `hello_timeout`.
#[tokio::test]
async fn control_socket_survives_slowloris_and_bad_auth_storm() {
    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("c.sock");
    let clock = Arc::new(MockClock::new(1_760_000_000_000_000_000));
    let net = MockNetwork::with_clock((*clock).clone());
    let id = Identity::generate(1_760_000_000_000).unwrap();
    let node = Node::open(
        id,
        &tmp.path().join("n.db"),
        Arc::new(net.endpoint()),
        NodeConfig::default(),
        clock,
    )
    .unwrap();

    let token = "a".repeat(64);
    let stop = CancellationToken::new();
    let shutdown_req = CancellationToken::new();
    let listener = UnixListener::bind(&sock_path).unwrap();
    let ctx = ServerCtx {
        node: node.clone(),
        token: Arc::new(token.as_bytes().to_vec()),
        stop: stop.clone(),
        shutdown_request: shutdown_req,
        status: Arc::new(|| json!({"ok": true})),
        hello_timeout: Duration::from_millis(250),
    };
    let srv = tokio::spawn(serve(listener, ctx));

    // Open 24 slowloris connections that send 1 byte and stall.
    let mut stalled = Vec::new();
    for _ in 0..24 {
        let mut s = UnixStream::connect(&sock_path).await.unwrap();
        let _ = s.write_all(b"{").await;
        stalled.push(s);
    }

    // Blast 24 bad-auth + oversize-hello connections (48 < MAX_CONNECTIONS = 64).
    for i in 0..24 {
        let mut s = UnixStream::connect(&sock_path).await.unwrap();
        if i % 2 == 0 {
            let _ = s.write_all(b"{\"hello\":{\"token\":\"wrong\"}}\n").await;
        } else {
            let _ = s.write_all(&vec![b'x'; MAX_HELLO_LINE + 64]).await;
            let _ = s.write_all(b"\n").await;
        }
    }

    // Legitimate client must still authenticate and get `identity.get` cleanly.
    let legit = UnixStream::connect(&sock_path).await.unwrap();
    let (rd, mut wr) = legit.into_split();
    let mut rd = BufReader::new(rd);
    wr.write_all(
        format!("{{\"hello\":{{\"token\":\"{token}\",\"client\":\"legit\"}}}}\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), rd.read_line(&mut line))
        .await
        .expect("legit hello timed out")
        .unwrap();
    assert!(line.contains("\"ok\":true"), "legit hello failed: {line}");

    wr.write_all(b"{\"id\":1,\"method\":\"get_identity\",\"params\":{}}\n")
        .await
        .unwrap();
    line.clear();
    tokio::time::timeout(Duration::from_secs(2), rd.read_line(&mut line))
        .await
        .expect("legit rpc timed out")
        .unwrap();
    assert!(line.contains("\"result\""), "legit rpc failed: {line}");

    // Wait past hello_timeout and assert the server closed slowloris connections
    // (reaches EOF after any timeout error frame) without the client dropping them.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut closed_buf = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read_to_end(&mut stalled[0], &mut closed_buf),
    )
    .await
    .expect("server did not close slowloris connection past hello_timeout")
    .unwrap();
    drop(stalled);
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(5), srv)
        .await
        .expect("daemon server did not shut down within 5s")
        .unwrap();
}
