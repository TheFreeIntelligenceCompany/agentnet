//! Lightweight, zero-extra-dependency observability for [`super::NativeWakuRelay`].
//!
//! Exposes lock-free atomic counters/gauges ([`RelayMetrics`]) and an optional,
//! DoS-bounded HTTP/1.1 server ([`MetricsServer`]) serving:
//! - `GET /healthz` (`application/json`)
//! - `GET /metrics` (`text/plain; version=0.0.4; charset=utf-8`, Prometheus format)
//!
//! Security posture:
//! - Disabled by default (`None`).
//! - Fail-closed bind policy: refuses non-loopback addresses unless
//!   `allow_non_loopback` is explicitly set to `true`.
//! - Bounded request header size (4 KiB), read/write timeouts (2 s), and
//!   bounded concurrent connections (64).

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::store_db::StoreStats;
use crate::TransportError;

/// Maximum accepted HTTP request size (4 KiB). Requests exceeding this limit
/// without completing headers are rejected with `431 Request Header Fields Too Large`.
const MAX_REQUEST_BYTES: usize = 4096;
/// Maximum time allowed to read a complete HTTP request header.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum time allowed to write and flush an HTTP response.
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Upper bound on concurrent HTTP scrape/health connections.
const MAX_CONCURRENT_CONNS: usize = 64;

/// Configuration for the optional relay HTTP `/healthz` + `/metrics` server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayMetricsConfig {
    /// Socket address to bind (e.g. `127.0.0.1:9100` or `127.0.0.1:0`).
    pub listen: SocketAddr,
    /// Fail-closed default (`false`): non-loopback bind addresses are refused
    /// unless this is explicitly set to `true`.
    pub allow_non_loopback: bool,
}

impl RelayMetricsConfig {
    /// Creates a loopback-only metrics config (`allow_non_loopback = false`).
    pub fn loopback(listen: SocketAddr) -> Self {
        Self {
            listen,
            allow_non_loopback: false,
        }
    }

    /// Validates fail-closed bind policy.
    pub fn validate(&self) -> Result<(), TransportError> {
        if !self.listen.ip().is_loopback() && !self.allow_non_loopback {
            return Err(TransportError::Isolation(format!(
                "refusing to bind relay metrics server to non-loopback address {} without explicit opt-in (--metrics-allow-non-loopback)",
                self.listen
            )));
        }
        Ok(())
    }
}

/// Point-in-time snapshot of [`RelayMetrics`] values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayMetricsSnapshot {
    /// Currently connected libp2p peer count.
    pub connected_peers: u64,
    /// Cumulative validated GossipSub frames accepted by the relay.
    pub gossipsub_frames_total: u64,
    /// Cumulative GossipSub frames dropped by per-peer rate limiting.
    pub gossipsub_rate_limited_total: u64,
    /// Cumulative Store v3 query requests received from verified peers.
    pub store_queries_total: u64,
    /// Cumulative Store v3 query requests rejected by per-peer rate limiting.
    pub store_rate_limited_total: u64,
    /// Current archived message count in the Store v3 database.
    pub store_rows: u64,
    /// Current aggregate raw message bytes in the Store v3 database.
    pub store_bytes: u64,
    /// Cumulative archived messages removed by age pruning or capacity eviction.
    pub store_evictions_total: u64,
    /// Whole seconds elapsed since the relay started.
    pub uptime_seconds: u64,
}

/// Lock-free atomic counters and gauges for [`super::NativeWakuRelay`].
pub struct RelayMetrics {
    peer_id: String,
    start_instant: Instant,
    connected_peers: AtomicU64,
    gossipsub_frames_total: AtomicU64,
    gossipsub_rate_limited_total: AtomicU64,
    store_queries_total: AtomicU64,
    store_rate_limited_total: AtomicU64,
    store_rows: AtomicU64,
    store_bytes: AtomicU64,
    store_evictions_total: AtomicU64,
}

impl RelayMetrics {
    /// Creates a new metrics registry bound to `peer_id` starting at `Instant::now()`.
    pub fn new(peer_id: impl Into<String>) -> Self {
        Self {
            peer_id: peer_id.into(),
            start_instant: Instant::now(),
            connected_peers: AtomicU64::new(0),
            gossipsub_frames_total: AtomicU64::new(0),
            gossipsub_rate_limited_total: AtomicU64::new(0),
            store_queries_total: AtomicU64::new(0),
            store_rate_limited_total: AtomicU64::new(0),
            store_rows: AtomicU64::new(0),
            store_bytes: AtomicU64::new(0),
            store_evictions_total: AtomicU64::new(0),
        }
    }

    /// Relay peer ID reported in `/healthz`.
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Whole seconds elapsed since this relay started.
    pub fn uptime_seconds(&self) -> u64 {
        self.start_instant.elapsed().as_secs()
    }

    /// Updates the `connected_peers` gauge.
    pub fn set_connected_peers(&self, count: u64) {
        self.connected_peers.store(count, Ordering::Relaxed);
    }

    /// Increments `gossipsub_frames_total`.
    pub fn inc_gossipsub_frames(&self) {
        self.gossipsub_frames_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments `gossipsub_rate_limited_total`.
    pub fn inc_gossipsub_rate_limited(&self) {
        self.gossipsub_rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increments `store_queries_total`.
    pub fn inc_store_queries(&self) {
        self.store_queries_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments `store_rate_limited_total`.
    pub fn inc_store_rate_limited(&self) {
        self.store_rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Updates Store v3 gauges and eviction counter from a [`StoreStats`] snapshot.
    pub fn sync_store_stats(&self, stats: StoreStats) {
        self.store_rows.store(stats.rows, Ordering::Relaxed);
        self.store_bytes.store(stats.bytes, Ordering::Relaxed);
        self.store_evictions_total
            .store(stats.evictions, Ordering::Relaxed);
    }

    /// Returns a consistent point-in-time snapshot of all metrics.
    pub fn snapshot(&self) -> RelayMetricsSnapshot {
        RelayMetricsSnapshot {
            connected_peers: self.connected_peers.load(Ordering::Relaxed),
            gossipsub_frames_total: self.gossipsub_frames_total.load(Ordering::Relaxed),
            gossipsub_rate_limited_total: self.gossipsub_rate_limited_total.load(Ordering::Relaxed),
            store_queries_total: self.store_queries_total.load(Ordering::Relaxed),
            store_rate_limited_total: self.store_rate_limited_total.load(Ordering::Relaxed),
            store_rows: self.store_rows.load(Ordering::Relaxed),
            store_bytes: self.store_bytes.load(Ordering::Relaxed),
            store_evictions_total: self.store_evictions_total.load(Ordering::Relaxed),
            uptime_seconds: self.uptime_seconds(),
        }
    }

    /// Renders `GET /healthz` JSON body without requiring `serde_json` so
    /// `waku-native` builds cleanly even with `--no-default-features`.
    pub fn render_healthz_json(&self) -> String {
        let s = self.snapshot();
        let mut escaped_peer = String::with_capacity(self.peer_id.len());
        for ch in self.peer_id.chars() {
            match ch {
                '"' => escaped_peer.push_str("\\\""),
                '\\' => escaped_peer.push_str("\\\\"),
                c if c.is_control() => {
                    let _ = write!(escaped_peer, "\\u{:04x}", c as u32);
                }
                c => escaped_peer.push(c),
            }
        }
        format!(
            "{{\"status\":\"ok\",\"peer_id\":\"{escaped_peer}\",\"connected_peers\":{},\"store_rows\":{},\"uptime_seconds\":{}}}\n",
            s.connected_peers, s.store_rows, s.uptime_seconds
        )
    }

    /// Renders `GET /metrics` in Prometheus text exposition format 0.0.4.
    pub fn render_prometheus(&self) -> String {
        let s = self.snapshot();
        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# HELP elipsis_relay_connected_peers Number of currently connected libp2p peers.\n\
             # TYPE elipsis_relay_connected_peers gauge\n\
             elipsis_relay_connected_peers {}",
            s.connected_peers
        );
        let _ = writeln!(
            out,
            "# HELP elipsis_relay_gossipsub_frames_total Total validated GossipSub frames accepted by the relay.\n\
             # TYPE elipsis_relay_gossipsub_frames_total counter\n\
             elipsis_relay_gossipsub_frames_total {}",
            s.gossipsub_frames_total
        );
        let _ = writeln!(
            out,
            "# HELP elipsis_relay_gossipsub_rate_limited_total Total GossipSub frames dropped by per-peer rate limiting.\n\
             # TYPE elipsis_relay_gossipsub_rate_limited_total counter\n\
             elipsis_relay_gossipsub_rate_limited_total {}",
            s.gossipsub_rate_limited_total
        );
        let _ = writeln!(
            out,
            "# HELP elipsis_relay_store_queries_total Total Store v3 query requests received from verified peers.\n\
             # TYPE elipsis_relay_store_queries_total counter\n\
             elipsis_relay_store_queries_total {}",
            s.store_queries_total
        );
        let _ = writeln!(
            out,
            "# HELP elipsis_relay_store_rate_limited_total Total Store v3 query requests rejected by per-peer rate limiting.\n\
             # TYPE elipsis_relay_store_rate_limited_total counter\n\
             elipsis_relay_store_rate_limited_total {}",
            s.store_rate_limited_total
        );
        let _ = writeln!(
            out,
            "# HELP elipsis_relay_store_rows Current number of messages archived in the Store v3 database.\n\
             # TYPE elipsis_relay_store_rows gauge\n\
             elipsis_relay_store_rows {}",
            s.store_rows
        );
        let _ = writeln!(
            out,
            "# HELP elipsis_relay_store_bytes Current total byte size of archived raw Waku messages.\n\
             # TYPE elipsis_relay_store_bytes gauge\n\
             elipsis_relay_store_bytes {}",
            s.store_bytes
        );
        let _ = writeln!(
            out,
            "# HELP elipsis_relay_store_evictions_total Total archived messages removed by age pruning or capacity eviction.\n\
             # TYPE elipsis_relay_store_evictions_total counter\n\
             elipsis_relay_store_evictions_total {}",
            s.store_evictions_total
        );
        let _ = writeln!(
            out,
            "# HELP elipsis_relay_uptime_seconds Seconds elapsed since the relay started.\n\
             # TYPE elipsis_relay_uptime_seconds gauge\n\
             elipsis_relay_uptime_seconds {}",
            s.uptime_seconds
        );
        out
    }
}

/// Minimal, DoS-bounded HTTP/1.1 server for `/healthz` and `/metrics`.
pub struct MetricsServer {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl MetricsServer {
    /// Validates `cfg`, binds the TCP listener, and starts serving requests
    /// until `cancel` is triggered or [`Self::shutdown`] is called.
    pub async fn start(
        cfg: RelayMetricsConfig,
        metrics: Arc<RelayMetrics>,
        cancel: CancellationToken,
    ) -> Result<Self, TransportError> {
        cfg.validate()?;
        let listener = TcpListener::bind(cfg.listen).await.map_err(|e| {
            TransportError::Unavailable(format!("bind metrics listener on {}: {e}", cfg.listen))
        })?;
        let local_addr = listener.local_addr().map_err(|e| {
            TransportError::Unavailable(format!("read metrics listener local_addr: {e}"))
        })?;
        let loop_cancel = cancel.clone();
        let task = tokio::spawn(run_accept_loop(listener, metrics, loop_cancel));
        Ok(Self {
            local_addr,
            cancel,
            task: Some(task),
        })
    }

    /// Actual bound socket address (useful when binding `:0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Cancels the accept loop and waits for it to exit cleanly.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

impl Drop for MetricsServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    metrics: Arc<RelayMetrics>,
    cancel: CancellationToken,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                break;
            }
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    if cancel.is_cancelled() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let metrics_clone = metrics.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_connection(stream, &metrics_clone).await;
                });
            }
        }
    }
}

enum ReadHeaderOutcome {
    Complete(Vec<u8>),
    TooLarge,
    Empty,
    Timeout,
    IoError,
}

async fn read_request_header(stream: &mut TcpStream) -> ReadHeaderOutcome {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let read_fut = async {
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => {
                    if buf.is_empty() {
                        return ReadHeaderOutcome::Empty;
                    }
                    return ReadHeaderOutcome::Complete(buf);
                }
                Ok(n) => {
                    if buf.len().saturating_add(n) > MAX_REQUEST_BYTES {
                        return ReadHeaderOutcome::TooLarge;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_complete(&buf) {
                        return ReadHeaderOutcome::Complete(buf);
                    }
                }
                Err(_) => return ReadHeaderOutcome::IoError,
            }
        }
    };
    match tokio::time::timeout(REQUEST_READ_TIMEOUT, read_fut).await {
        Ok(outcome) => outcome,
        Err(_) => ReadHeaderOutcome::Timeout,
    }
}

fn header_complete(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n")
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &str,
) {
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         {extra_headers}\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    let _ = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, async {
        let _ = stream.write_all(head.as_bytes()).await;
        if !body.is_empty() {
            let _ = stream.write_all(body.as_bytes()).await;
        }
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    })
    .await;
}

async fn handle_connection(mut stream: TcpStream, metrics: &RelayMetrics) {
    let raw = match read_request_header(&mut stream).await {
        ReadHeaderOutcome::Complete(b) => b,
        ReadHeaderOutcome::TooLarge => {
            write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                "",
                "request header exceeds 4096 bytes\n",
            )
            .await;
            return;
        }
        ReadHeaderOutcome::Timeout => {
            write_http_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain; charset=utf-8",
                "",
                "request timed out\n",
            )
            .await;
            return;
        }
        ReadHeaderOutcome::Empty | ReadHeaderOutcome::IoError => return,
    };

    let Ok(text) = std::str::from_utf8(&raw) else {
        write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            "",
            "invalid utf-8 request\n",
        )
        .await;
        return;
    };

    let first_line = text.lines().next().unwrap_or("").trim_end_matches('\r');
    let mut parts = first_line.split_ascii_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain; charset=utf-8",
            "",
            "malformed request line\n",
        )
        .await;
        return;
    };

    if !version.starts_with("HTTP/1.") {
        write_http_response(
            &mut stream,
            "505 HTTP Version Not Supported",
            "text/plain; charset=utf-8",
            "",
            "unsupported HTTP version\n",
        )
        .await;
        return;
    }

    if method != "GET" {
        write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "Allow: GET\r\n",
            "method not allowed\n",
        )
        .await;
        return;
    }

    let path = target.split('?').next().unwrap_or(target);
    match path {
        "/healthz" => {
            let body = metrics.render_healthz_json();
            write_http_response(&mut stream, "200 OK", "application/json", "", &body).await;
        }
        "/metrics" => {
            let body = metrics.render_prometheus();
            write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                "",
                &body,
            )
            .await;
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                "",
                "not found\n",
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_bind_refused_unless_opted_in() {
        let public_cfg = RelayMetricsConfig {
            listen: "0.0.0.0:9100".parse().unwrap(),
            allow_non_loopback: false,
        };
        assert!(matches!(
            public_cfg.validate(),
            Err(TransportError::Isolation(_))
        ));

        let lan_cfg = RelayMetricsConfig {
            listen: "192.168.1.50:9100".parse().unwrap(),
            allow_non_loopback: false,
        };
        assert!(matches!(
            lan_cfg.validate(),
            Err(TransportError::Isolation(_))
        ));

        let opted_in = RelayMetricsConfig {
            listen: "0.0.0.0:9100".parse().unwrap(),
            allow_non_loopback: true,
        };
        assert!(opted_in.validate().is_ok());

        let v4_loop = RelayMetricsConfig::loopback("127.0.0.1:0".parse().unwrap());
        assert!(v4_loop.validate().is_ok());

        let v6_loop = RelayMetricsConfig::loopback("[::1]:0".parse().unwrap());
        assert!(v6_loop.validate().is_ok());
    }

    #[test]
    fn prometheus_and_healthz_render_expected_fields() {
        let m = RelayMetrics::new("16Uiu2HAmTestPeer");
        m.set_connected_peers(3);
        m.inc_gossipsub_frames();
        m.inc_gossipsub_frames();
        m.inc_gossipsub_rate_limited();
        m.inc_store_queries();
        m.inc_store_rate_limited();
        m.sync_store_stats(StoreStats {
            rows: 42,
            bytes: 12_345,
            evictions: 7,
        });

        let health = m.render_healthz_json();
        assert!(health.contains("\"status\":\"ok\""));
        assert!(health.contains("\"peer_id\":\"16Uiu2HAmTestPeer\""));
        assert!(health.contains("\"connected_peers\":3"));
        assert!(health.contains("\"store_rows\":42"));
        assert!(health.contains("\"uptime_seconds\":"));

        let prom = m.render_prometheus();
        for expected in [
            "# TYPE elipsis_relay_connected_peers gauge",
            "elipsis_relay_connected_peers 3",
            "# TYPE elipsis_relay_gossipsub_frames_total counter",
            "elipsis_relay_gossipsub_frames_total 2",
            "# TYPE elipsis_relay_gossipsub_rate_limited_total counter",
            "elipsis_relay_gossipsub_rate_limited_total 1",
            "# TYPE elipsis_relay_store_queries_total counter",
            "elipsis_relay_store_queries_total 1",
            "# TYPE elipsis_relay_store_rate_limited_total counter",
            "elipsis_relay_store_rate_limited_total 1",
            "# TYPE elipsis_relay_store_rows gauge",
            "elipsis_relay_store_rows 42",
            "# TYPE elipsis_relay_store_bytes gauge",
            "elipsis_relay_store_bytes 12345",
            "# TYPE elipsis_relay_store_evictions_total counter",
            "elipsis_relay_store_evictions_total 7",
            "# TYPE elipsis_relay_uptime_seconds gauge",
            "elipsis_relay_uptime_seconds ",
        ] {
            assert!(prom.contains(expected), "missing `{expected}` in:\n{prom}");
        }
    }
}
