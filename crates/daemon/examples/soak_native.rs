//! Automated soak & idle-bandwidth benchmark for the native pure-Rust Waku v2
//! relay + Store v3 + N real `elipsis_core::Node` agents on SQLite.
//!
//! Spins up:
//! - One real `NativeWakuRelay` with on-disk SQLite Store v3 and HTTP `/healthz` + `/metrics`.
//! - `N` real `NativeWakuTransport` + `Node` agents with on-disk SQLite inbox/outbox stores
//!   exchanging end-to-end RFC 9580 OpenPGP encrypted messages and authenticated receipts.
//!
//! Measures:
//! - Quiet-period (idle window) relay metrics delta, store bytes/sec, RSS, and FD stability.
//! - Sustained active message delivery latency (min/p50/p95/p99/max) and loss count.
//! - Periodic time-series of process RSS (KiB), open FD count, SQLite DB+WAL+SHM bytes,
//!   and scraped Prometheus `/metrics` counters.
//!
//! Usage:
//!   cargo run --release --locked -p elipsis-daemon --example soak_native -- \
//!     --duration-secs 60 --agents 4 --idle-secs 15 --interval-ms 250 --out-dir results/soak

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use elipsis_core::api::{AddContactRequest, AgentApi, DeliveryState, SendMessageRequest};
use elipsis_core::config::NodeConfig;
use elipsis_core::identity::Identity;
use elipsis_core::{Clock, Node, SystemClock};
use elipsis_transport::waku_native::{
    NativeRelayConfig, NativeWakuConfig, NativeWakuRelay, NativeWakuTransport, RelayMetricsConfig,
};
use elipsis_transport::Transport;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

struct Args {
    duration_secs: u64,
    agents: usize,
    idle_secs: u64,
    interval_ms: u64,
    sample_secs: u64,
    out_dir: PathBuf,
    json_name: String,
}

fn parse_args() -> Args {
    let mut duration_secs = 60u64;
    let mut agents = 4usize;
    let mut idle_secs = 15u64;
    let mut interval_ms = 250u64;
    let mut sample_secs = 5u64;
    let mut out_dir = PathBuf::from("results/soak");
    let mut json_name = String::from("soak.json");

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--duration-secs" => {
                duration_secs = it
                    .next()
                    .expect("--duration-secs needs a value")
                    .parse()
                    .expect("invalid --duration-secs");
            }
            "--agents" => {
                agents = it
                    .next()
                    .expect("--agents needs a value")
                    .parse()
                    .expect("invalid --agents");
            }
            "--idle-secs" => {
                idle_secs = it
                    .next()
                    .expect("--idle-secs needs a value")
                    .parse()
                    .expect("invalid --idle-secs");
            }
            "--interval-ms" => {
                interval_ms = it
                    .next()
                    .expect("--interval-ms needs a value")
                    .parse()
                    .expect("invalid --interval-ms");
            }
            "--sample-secs" => {
                sample_secs = it
                    .next()
                    .expect("--sample-secs needs a value")
                    .parse()
                    .expect("invalid --sample-secs");
            }
            "--out-dir" => {
                out_dir = PathBuf::from(it.next().expect("--out-dir needs a path"));
            }
            "--json-name" => {
                json_name = it.next().expect("--json-name needs a filename");
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: soak_native [--duration-secs 60] [--agents 4] [--idle-secs 15] \
                     [--interval-ms 250] [--sample-secs 5] [--out-dir results/soak] [--json-name soak.json]"
                );
                std::process::exit(0);
            }
            other => panic!("unknown argument: {other}"),
        }
    }
    assert!(agents >= 2, "--agents must be >= 2");
    assert!(interval_ms >= 10, "--interval-ms must be >= 10");
    assert!(sample_secs >= 1, "--sample-secs must be >= 1");
    Args {
        duration_secs,
        agents,
        idle_secs,
        interval_ms,
        sample_secs,
        out_dir,
        json_name,
    }
}

#[derive(Clone, Debug, Default, Serialize)]
struct ScrapedMetrics {
    connected_peers: u64,
    gossipsub_frames_total: u64,
    gossipsub_rate_limited_total: u64,
    store_queries_total: u64,
    store_rate_limited_total: u64,
    store_rows: u64,
    store_bytes: u64,
    store_evictions_total: u64,
    uptime_seconds: u64,
}

#[derive(Clone, Debug, Serialize)]
struct SamplePoint {
    elapsed_secs: f64,
    phase: String,
    rss_kib: u64,
    open_fds: u64,
    relay_sqlite_bytes: u64,
    agents_sqlite_bytes: u64,
    sent_so_far: usize,
    delivered_so_far: usize,
    metrics: ScrapedMetrics,
}

#[derive(Clone, Debug, Serialize)]
struct IdleReport {
    duration_secs: f64,
    gossipsub_frames_delta: u64,
    store_queries_delta: u64,
    store_rows_delta: i64,
    store_bytes_delta: i64,
    store_bytes_per_sec: f64,
    sqlite_disk_bytes_delta: i64,
    rss_start_kib: u64,
    rss_end_kib: u64,
    open_fds_start: u64,
    open_fds_end: u64,
}

#[derive(Clone, Debug, Serialize)]
struct LatencyStatsMs {
    count: usize,
    min_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

#[derive(Clone, Debug, Serialize)]
struct SoakReport {
    run_timestamp_utc: String,
    environment: String,
    os: String,
    arch: String,
    duration_secs_configured: u64,
    idle_secs_configured: u64,
    active_secs_configured: u64,
    agents: usize,
    interval_ms: u64,
    actual_total_secs: f64,
    healthz_ok: bool,
    relay_peer_id: String,
    idle_window: IdleReport,
    messages_sent: usize,
    messages_delivered: usize,
    messages_lost: usize,
    messages_failed_or_expired: usize,
    delivery_latency_ms: LatencyStatsMs,
    rss_initial_kib: u64,
    rss_peak_kib: u64,
    rss_final_kib: u64,
    rss_growth_kib: i64,
    open_fds_initial: u64,
    open_fds_peak: u64,
    open_fds_final: u64,
    relay_sqlite_final_bytes: u64,
    agents_sqlite_final_bytes: u64,
    final_metrics: ScrapedMetrics,
    samples: Vec<SamplePoint>,
}

fn rss_kib(pid: u32) -> u64 {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .trim()
            .parse::<u64>()
            .unwrap_or(0),
        Err(_) => 0,
    }
}

fn open_fd_count(pid: u32) -> u64 {
    for dir in ["/proc/self/fd", "/dev/fd"] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            // Subtract 1 for the directory handle opened by read_dir itself.
            let n = rd.count();
            return n.saturating_sub(1) as u64;
        }
    }
    let out = Command::new("lsof")
        .args(["-n", "-p", &pid.to_string()])
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .count()
            .saturating_sub(1) as u64,
        Err(_) => 0,
    }
}

fn sqlite_family_bytes(db_path: &Path) -> u64 {
    let base = db_path.as_os_str().to_string_lossy();
    let mut total = 0u64;
    for suffix in ["", "-wal", "-shm"] {
        let p = PathBuf::from(format!("{base}{suffix}"));
        if let Ok(meta) = std::fs::metadata(&p) {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn utc_now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Format using `date -u` if available, else raw unix epoch seconds.
    if let Ok(out) = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !s.is_empty() {
            return s;
        }
    }
    format!("unix:{secs}")
}

async fn scrape_metrics(http: &reqwest::Client, addr: SocketAddr) -> ScrapedMetrics {
    let url = format!("http://{addr}/metrics");
    let body = http
        .get(&url)
        .send()
        .await
        .expect("GET /metrics failed")
        .text()
        .await
        .expect("read /metrics body");
    let mut kv = HashMap::new();
    for line in body.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if let Ok(num) = v.parse::<u64>() {
                kv.insert(k.to_owned(), num);
            }
        }
    }
    ScrapedMetrics {
        connected_peers: kv
            .get("elipsis_relay_connected_peers")
            .copied()
            .unwrap_or(0),
        gossipsub_frames_total: kv
            .get("elipsis_relay_gossipsub_frames_total")
            .copied()
            .unwrap_or(0),
        gossipsub_rate_limited_total: kv
            .get("elipsis_relay_gossipsub_rate_limited_total")
            .copied()
            .unwrap_or(0),
        store_queries_total: kv
            .get("elipsis_relay_store_queries_total")
            .copied()
            .unwrap_or(0),
        store_rate_limited_total: kv
            .get("elipsis_relay_store_rate_limited_total")
            .copied()
            .unwrap_or(0),
        store_rows: kv.get("elipsis_relay_store_rows").copied().unwrap_or(0),
        store_bytes: kv.get("elipsis_relay_store_bytes").copied().unwrap_or(0),
        store_evictions_total: kv
            .get("elipsis_relay_store_evictions_total")
            .copied()
            .unwrap_or(0),
        uptime_seconds: kv.get("elipsis_relay_uptime_seconds").copied().unwrap_or(0),
    }
}

async fn check_healthz(http: &reqwest::Client, addr: SocketAddr) -> bool {
    let url = format!("http://{addr}/healthz");
    let Ok(resp) = http.get(&url).send().await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(body) = resp.text().await else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else {
        return false;
    };
    v["status"].as_str() == Some("ok")
}

fn render_summary_md(r: &SoakReport, json_filename: &str) -> String {
    let mib = |kib: u64| kib as f64 / 1024.0;
    format!(
        "# Native Rust Waku v2 Soak & Idle-Bandwidth Benchmark\n\n\
         > **Scope & Honesty Notice:** This report records a **localhost {os} {arch} {dur} s soak run** \
         (in-process `NativeWakuRelay` + {agents} real `NativeWakuTransport`/`Node` SQLite agents on loopback). \
         A **48–72 hour multi-host cloud VM soak is UNTESTED**; reproduce on a dedicated VM with:\n\
         > ```bash\n\
         > scripts/soak-bench.sh --duration-secs 259200 --agents 4 --idle-secs 300 --interval-ms 1000 --out-dir results/soak-72h\n\
         > ```\n\n\
         ## Run Metadata\n\n\
         | Field | Value |\n\
         |---|---|\n\
         | Timestamp (UTC) | `{ts}` |\n\
         | Environment | {env} (`{os}/{arch}`) |\n\
         | Raw JSON | [`{json_filename}`](./{json_filename}) |\n\
         | Configured duration | {dur} s ({idle_cfg} s idle + {act_cfg} s active) |\n\
         | Actual elapsed (incl. drain) | {actual:.2} s |\n\
         | Agents | {agents} (`NativeWakuTransport` + `Node` + SQLite WAL) |\n\
         | Active cadence | 1 message every {interval} ms (ring topology) |\n\
         | Relay `/healthz` | {healthz} (`peer_id={peer_id}`) |\n\n\
         ## Idle-Window Measurement ({idle_actual:.2} s, zero messages sent)\n\n\
         | Metric | Value |\n\
         |---|---|\n\
         | GossipSub frames delta | {idle_gs} |\n\
         | Store v3 queries delta | {idle_sq} |\n\
         | Store archive rows delta | {idle_rows} |\n\
         | Store archive bytes delta | {idle_bytes} B ({idle_bps:.2} B/s) |\n\
         | SQLite disk bytes delta (relay + agents) | {idle_disk} B |\n\
         | Process RSS (start -> end) | {idle_rss_s:.2} MiB -> {idle_rss_e:.2} MiB |\n\
         | Open FDs (start -> end) | {idle_fd_s} -> {idle_fd_e} |\n\n\
         ## Active Soak Delivery & Latency\n\n\
         | Metric | Value |\n\
         |---|---|\n\
         | Messages sent | {sent} |\n\
         | Authenticated receipts delivered | {delivered} |\n\
         | Messages lost | {lost} |\n\
         | Failed / expired | {failed} |\n\
         | Delivery RTT min / p50 / p95 / p99 / max | {lmin:.1} ms / {lp50:.1} ms / {lp95:.1} ms / {lp99:.1} ms / {lmax:.1} ms |\n\n\
         ## Resource & Relay `/metrics` Totals\n\n\
         | Metric | Value |\n\
         |---|---|\n\
         | Process RSS (initial / peak / final / growth) | {rss_i:.2} MiB / {rss_p:.2} MiB / {rss_f:.2} MiB / {rss_g:+.2} MiB |\n\
         | Open FDs (initial / peak / final) | {fd_i} / {fd_p} / {fd_f} |\n\
         | Relay SQLite DB+WAL+SHM final | {relay_db} B ({relay_db_kib:.1} KiB) |\n\
         | Agents SQLite DB+WAL+SHM final (total across {agents}) | {agents_db} B ({agents_db_kib:.1} KiB) |\n\
         | `elipsis_relay_connected_peers` | {m_peers} |\n\
         | `elipsis_relay_gossipsub_frames_total` | {m_gs} |\n\
         | `elipsis_relay_gossipsub_rate_limited_total` | {m_gs_rl} |\n\
         | `elipsis_relay_store_queries_total` | {m_sq} |\n\
         | `elipsis_relay_store_rate_limited_total` | {m_sq_rl} |\n\
         | `elipsis_relay_store_rows` | {m_rows} |\n\
         | `elipsis_relay_store_bytes` | {m_bytes} B |\n\
         | `elipsis_relay_store_evictions_total` | {m_evict} |\n\
         | `elipsis_relay_uptime_seconds` | {m_up} s |\n",
        os = r.os,
        arch = r.arch,
        dur = r.duration_secs_configured,
        agents = r.agents,
        ts = r.run_timestamp_utc,
        env = r.environment,
        idle_cfg = r.idle_secs_configured,
        act_cfg = r.active_secs_configured,
        actual = r.actual_total_secs,
        interval = r.interval_ms,
        healthz = if r.healthz_ok { "200 OK" } else { "FAILED" },
        peer_id = r.relay_peer_id,
        idle_actual = r.idle_window.duration_secs,
        idle_gs = r.idle_window.gossipsub_frames_delta,
        idle_sq = r.idle_window.store_queries_delta,
        idle_rows = r.idle_window.store_rows_delta,
        idle_bytes = r.idle_window.store_bytes_delta,
        idle_bps = r.idle_window.store_bytes_per_sec,
        idle_disk = r.idle_window.sqlite_disk_bytes_delta,
        idle_rss_s = mib(r.idle_window.rss_start_kib),
        idle_rss_e = mib(r.idle_window.rss_end_kib),
        idle_fd_s = r.idle_window.open_fds_start,
        idle_fd_e = r.idle_window.open_fds_end,
        sent = r.messages_sent,
        delivered = r.messages_delivered,
        lost = r.messages_lost,
        failed = r.messages_failed_or_expired,
        lmin = r.delivery_latency_ms.min_ms,
        lp50 = r.delivery_latency_ms.p50_ms,
        lp95 = r.delivery_latency_ms.p95_ms,
        lp99 = r.delivery_latency_ms.p99_ms,
        lmax = r.delivery_latency_ms.max_ms,
        rss_i = mib(r.rss_initial_kib),
        rss_p = mib(r.rss_peak_kib),
        rss_f = mib(r.rss_final_kib),
        rss_g = r.rss_growth_kib as f64 / 1024.0,
        fd_i = r.open_fds_initial,
        fd_p = r.open_fds_peak,
        fd_f = r.open_fds_final,
        relay_db = r.relay_sqlite_final_bytes,
        relay_db_kib = r.relay_sqlite_final_bytes as f64 / 1024.0,
        agents_db = r.agents_sqlite_final_bytes,
        agents_db_kib = r.agents_sqlite_final_bytes as f64 / 1024.0,
        m_peers = r.final_metrics.connected_peers,
        m_gs = r.final_metrics.gossipsub_frames_total,
        m_gs_rl = r.final_metrics.gossipsub_rate_limited_total,
        m_sq = r.final_metrics.store_queries_total,
        m_sq_rl = r.final_metrics.store_rate_limited_total,
        m_rows = r.final_metrics.store_rows,
        m_bytes = r.final_metrics.store_bytes,
        m_evict = r.final_metrics.store_evictions_total,
        m_up = r.final_metrics.uptime_seconds,
    )
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args();
    let idle_secs = args.idle_secs.min(args.duration_secs.saturating_sub(1));
    let active_secs = args.duration_secs.saturating_sub(idle_secs);
    let pid = std::process::id();

    let tmp = tempfile::tempdir()?;
    let relay_db_path = tmp.path().join("relay-store.sqlite3");

    println!(
        "=== Elipsis Native Soak Benchmark (duration={}s, idle={}s, active={}s, agents={}, interval={}ms) ===",
        args.duration_secs, idle_secs, active_secs, args.agents, args.interval_ms
    );

    // 1. Start real NativeWakuRelay with on-disk SQLite Store v3 + loopback /metrics server.
    let relay = NativeWakuRelay::start_with_metrics(
        NativeRelayConfig {
            listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
            store_db_path: Some(relay_db_path.clone()),
            ..Default::default()
        },
        Some(RelayMetricsConfig::loopback("127.0.0.1:0".parse()?)),
    )
    .await?;
    let relay_maddr = relay.multiaddrs()[0].clone();
    let metrics_addr = relay.metrics_addr().expect("metrics server must be active");
    let relay_peer_id = relay.peer_id().to_string();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()?;
    let healthz_ok = check_healthz(&http, metrics_addr).await;
    assert!(healthz_ok, "relay /healthz must return 200 OK");

    // 2. Start N real NativeWakuTransport + elipsis_core::Node agents on SQLite.
    let clock = Arc::new(SystemClock);
    let mut nodes: Vec<Arc<Node>> = Vec::with_capacity(args.agents);
    let mut transports: Vec<Arc<NativeWakuTransport>> = Vec::with_capacity(args.agents);
    let mut agent_db_paths: Vec<PathBuf> = Vec::with_capacity(args.agents);
    let mut addrs: Vec<String> = Vec::with_capacity(args.agents);
    let mut certs: Vec<String> = Vec::with_capacity(args.agents);

    for i in 0..args.agents {
        let transport = Arc::new(
            NativeWakuTransport::start(NativeWakuConfig {
                static_peers: vec![relay_maddr.clone()],
                redial_interval: Duration::from_millis(250),
                ..Default::default()
            })
            .await?,
        );
        let db_path = tmp.path().join(format!("agent-{i}.db"));
        let identity = Identity::generate_default(clock.now_ms())?;
        let mut ncfg = NodeConfig::default();
        ncfg.delivery.poll_interval_ms = 50;
        let node = Node::open(identity, &db_path, transport.clone(), ncfg, clock.clone())?;
        let info = node.get_identity().await?;
        addrs.push(info.agent_id);
        certs.push(info.contact_record);
        agent_db_paths.push(db_path);
        transports.push(transport);
        nodes.push(node);
    }

    // Wait for every agent transport to complete metadata handshake with the relay.
    let ready_deadline = Instant::now() + Duration::from_secs(15);
    for (idx, tr) in transports.iter().enumerate() {
        while !tr.status().await.ready {
            assert!(
                Instant::now() < ready_deadline,
                "agent {idx} transport never became ready"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    // Add ring contacts: each agent trusts (i+1)%N and (i+N-1)%N.
    for (i, node) in nodes.iter().enumerate() {
        for peer in [(i + 1) % args.agents, (i + args.agents - 1) % args.agents] {
            node.add_contact(AddContactRequest {
                contact_record: certs[peer].clone(),
                expected_address: Some(addrs[peer].clone()),
                alias: Some(format!("a{peer}")),
                trust: None,
            })
            .await?;
        }
        node.step_receive().await?;
    }

    // Spawn Node::run loops.
    let stop = CancellationToken::new();
    let mut node_tasks = Vec::with_capacity(args.agents);
    for node in &nodes {
        let n = node.clone();
        let tok = stop.clone();
        node_tasks.push(tokio::spawn(async move {
            let _ = n.run(tok).await;
        }));
    }

    // Wait briefly for GossipSub mesh graft + run 1 warmup roundtrip so baseline RSS/WAL settles.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let warm = nodes[0]
        .send_message(SendMessageRequest {
            recipient: addrs[1].clone(),
            body: "soak-warmup".into(),
            ..Default::default()
        })
        .await?;
    let warm_deadline = Instant::now() + Duration::from_secs(15);
    while nodes[0]
        .get_message_status(warm.message_id.clone())
        .await?
        .state
        != DeliveryState::Delivered
    {
        assert!(
            Instant::now() < warm_deadline,
            "warmup message never delivered"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    // Let relay archive + initial history sync settle before entering idle window.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let soak_t0 = Instant::now();
    let total_agents_db =
        |paths: &[PathBuf]| -> u64 { paths.iter().map(|p| sqlite_family_bytes(p)).sum() };

    let mut samples: Vec<SamplePoint> = Vec::new();
    let rss_initial_kib = rss_kib(pid);
    let open_fds_initial = open_fd_count(pid);
    let mut rss_peak_kib = rss_initial_kib;
    let mut open_fds_peak = open_fds_initial;

    // 3. Idle window: zero messages sent.
    println!("[phase 1/2] idle window ({idle_secs}s, zero messages sent)...");
    let idle_t0 = Instant::now();
    let idle_metrics_start = scrape_metrics(&http, metrics_addr).await;
    let idle_disk_start = sqlite_family_bytes(&relay_db_path) + total_agents_db(&agent_db_paths);
    let idle_rss_start = rss_kib(pid);
    let idle_fd_start = open_fd_count(pid);

    let idle_end_at = idle_t0 + Duration::from_secs(idle_secs);
    while Instant::now() < idle_end_at {
        let m = scrape_metrics(&http, metrics_addr).await;
        let r = rss_kib(pid);
        let fd = open_fd_count(pid);
        rss_peak_kib = rss_peak_kib.max(r);
        open_fds_peak = open_fds_peak.max(fd);
        samples.push(SamplePoint {
            elapsed_secs: soak_t0.elapsed().as_secs_f64(),
            phase: "idle".into(),
            rss_kib: r,
            open_fds: fd,
            relay_sqlite_bytes: sqlite_family_bytes(&relay_db_path),
            agents_sqlite_bytes: total_agents_db(&agent_db_paths),
            sent_so_far: 0,
            delivered_so_far: 0,
            metrics: m,
        });
        let remaining = idle_end_at.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        tokio::time::sleep(remaining.min(Duration::from_secs(args.sample_secs))).await;
    }

    let idle_elapsed = idle_t0.elapsed().as_secs_f64().max(0.001);
    let idle_metrics_end = scrape_metrics(&http, metrics_addr).await;
    let idle_disk_end = sqlite_family_bytes(&relay_db_path) + total_agents_db(&agent_db_paths);
    let idle_rss_end = rss_kib(pid);
    let idle_fd_end = open_fd_count(pid);
    let idle_store_bytes_delta =
        idle_metrics_end.store_bytes as i64 - idle_metrics_start.store_bytes as i64;
    let idle_report = IdleReport {
        duration_secs: idle_elapsed,
        gossipsub_frames_delta: idle_metrics_end
            .gossipsub_frames_total
            .saturating_sub(idle_metrics_start.gossipsub_frames_total),
        store_queries_delta: idle_metrics_end
            .store_queries_total
            .saturating_sub(idle_metrics_start.store_queries_total),
        store_rows_delta: idle_metrics_end.store_rows as i64 - idle_metrics_start.store_rows as i64,
        store_bytes_delta: idle_store_bytes_delta,
        store_bytes_per_sec: idle_store_bytes_delta as f64 / idle_elapsed,
        sqlite_disk_bytes_delta: idle_disk_end as i64 - idle_disk_start as i64,
        rss_start_kib: idle_rss_start,
        rss_end_kib: idle_rss_end,
        open_fds_start: idle_fd_start,
        open_fds_end: idle_fd_end,
    };

    // 4. Active soak window: send encrypted messages in a ring every `interval_ms`.
    println!(
        "[phase 2/2] active soak ({active_secs}s, cadence={}ms)...",
        args.interval_ms
    );
    let active_t0 = Instant::now();
    let active_end_at = active_t0 + Duration::from_secs(active_secs);
    let mut send_tick = tokio::time::interval(Duration::from_millis(args.interval_ms));
    send_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut poll_tick = tokio::time::interval(Duration::from_millis(20));
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut sample_tick = tokio::time::interval(Duration::from_secs(args.sample_secs));
    sample_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    sample_tick.tick().await;

    // Track in-flight messages: (sender_idx, message_id, sent_instant)
    let mut inflight: Vec<(usize, String, Instant)> = Vec::new();
    let mut latencies_ms: Vec<f64> = Vec::new();
    let mut sent_count = 0usize;
    let mut delivered_count = 0usize;
    let mut failed_or_expired = 0usize;
    let mut seq = 0usize;

    while Instant::now() < active_end_at {
        tokio::select! {
            _ = send_tick.tick() => {
                let sender_idx = seq % args.agents;
                let recip_idx = (sender_idx + 1) % args.agents;
                let t_send = Instant::now();
                let res = nodes[sender_idx]
                    .send_message(SendMessageRequest {
                        recipient: addrs[recip_idx].clone(),
                        body: format!("soak-msg-{seq:06} from a{sender_idx} to a{recip_idx}"),
                        ..Default::default()
                    })
                    .await?;
                sent_count += 1;
                seq += 1;
                inflight.push((sender_idx, res.message_id, t_send));
            }
            _ = poll_tick.tick(), if !inflight.is_empty() => {
                let mut still_pending = Vec::with_capacity(inflight.len());
                for (s_idx, mid, ts) in inflight.drain(..) {
                    let st = nodes[s_idx].get_message_status(mid.clone()).await?;
                    match st.state {
                        DeliveryState::Delivered => {
                            delivered_count += 1;
                            latencies_ms.push(ts.elapsed().as_secs_f64() * 1000.0);
                        }
                        DeliveryState::Failed | DeliveryState::Expired => {
                            failed_or_expired += 1;
                        }
                        DeliveryState::Queued | DeliveryState::Sent => {
                            still_pending.push((s_idx, mid, ts));
                        }
                    }
                }
                inflight = still_pending;
            }
            _ = sample_tick.tick() => {
                let m = scrape_metrics(&http, metrics_addr).await;
                let r = rss_kib(pid);
                let fd = open_fd_count(pid);
                rss_peak_kib = rss_peak_kib.max(r);
                open_fds_peak = open_fds_peak.max(fd);
                samples.push(SamplePoint {
                    elapsed_secs: soak_t0.elapsed().as_secs_f64(),
                    phase: "active".into(),
                    rss_kib: r,
                    open_fds: fd,
                    relay_sqlite_bytes: sqlite_family_bytes(&relay_db_path),
                    agents_sqlite_bytes: total_agents_db(&agent_db_paths),
                    sent_so_far: sent_count,
                    delivered_so_far: delivered_count,
                    metrics: m,
                });
            }
        }
    }

    // Drain any in-flight messages sent right before the active window ended (up to 15 s).
    let drain_deadline = Instant::now() + Duration::from_secs(15);
    while !inflight.is_empty() && Instant::now() < drain_deadline {
        let mut still_pending = Vec::with_capacity(inflight.len());
        for (s_idx, mid, ts) in inflight.drain(..) {
            let st = nodes[s_idx].get_message_status(mid.clone()).await?;
            match st.state {
                DeliveryState::Delivered => {
                    delivered_count += 1;
                    latencies_ms.push(ts.elapsed().as_secs_f64() * 1000.0);
                }
                DeliveryState::Failed | DeliveryState::Expired => {
                    failed_or_expired += 1;
                }
                DeliveryState::Queued | DeliveryState::Sent => {
                    still_pending.push((s_idx, mid, ts));
                }
            }
        }
        inflight = still_pending;
        if !inflight.is_empty() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    let final_metrics = scrape_metrics(&http, metrics_addr).await;
    let rss_final_kib = rss_kib(pid);
    let open_fds_final = open_fd_count(pid);
    rss_peak_kib = rss_peak_kib.max(rss_final_kib);
    open_fds_peak = open_fds_peak.max(open_fds_final);
    let relay_sqlite_final_bytes = sqlite_family_bytes(&relay_db_path);
    let agents_sqlite_final_bytes = total_agents_db(&agent_db_paths);
    let actual_total_secs = soak_t0.elapsed().as_secs_f64();

    samples.push(SamplePoint {
        elapsed_secs: actual_total_secs,
        phase: "final".into(),
        rss_kib: rss_final_kib,
        open_fds: open_fds_final,
        relay_sqlite_bytes: relay_sqlite_final_bytes,
        agents_sqlite_bytes: agents_sqlite_final_bytes,
        sent_so_far: sent_count,
        delivered_so_far: delivered_count,
        metrics: final_metrics.clone(),
    });

    // Clean shutdown of agents and relay.
    stop.cancel();
    for t in node_tasks {
        let _ = t.await;
    }
    drop(nodes);
    drop(transports);
    relay.shutdown().await;

    latencies_ms.sort_by(f64::total_cmp);
    let latency_stats = LatencyStatsMs {
        count: latencies_ms.len(),
        min_ms: latencies_ms.first().copied().unwrap_or(0.0),
        p50_ms: pct(&latencies_ms, 50.0),
        p95_ms: pct(&latencies_ms, 95.0),
        p99_ms: pct(&latencies_ms, 99.0),
        max_ms: latencies_ms.last().copied().unwrap_or(0.0),
    };
    let lost = sent_count.saturating_sub(delivered_count);

    let report = SoakReport {
        run_timestamp_utc: utc_now_iso(),
        environment: format!(
            "localhost {} {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        ),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        duration_secs_configured: args.duration_secs,
        idle_secs_configured: idle_secs,
        active_secs_configured: active_secs,
        agents: args.agents,
        interval_ms: args.interval_ms,
        actual_total_secs,
        healthz_ok,
        relay_peer_id,
        idle_window: idle_report,
        messages_sent: sent_count,
        messages_delivered: delivered_count,
        messages_lost: lost,
        messages_failed_or_expired: failed_or_expired,
        delivery_latency_ms: latency_stats,
        rss_initial_kib,
        rss_peak_kib,
        rss_final_kib,
        rss_growth_kib: rss_final_kib as i64 - rss_initial_kib as i64,
        open_fds_initial,
        open_fds_peak,
        open_fds_final,
        relay_sqlite_final_bytes,
        agents_sqlite_final_bytes,
        final_metrics,
        samples,
    };

    std::fs::create_dir_all(&args.out_dir)?;
    let json_path = args.out_dir.join(&args.json_name);
    let summary_path = args.out_dir.join("SUMMARY.md");
    std::fs::write(&json_path, serde_json::to_string_pretty(&report)?)?;
    std::fs::write(&summary_path, render_summary_md(&report, &args.json_name))?;

    println!(
        "done: sent={sent_count} delivered={delivered_count} lost={lost} \
         p50={:.1}ms p95={:.1}ms p99={:.1}ms rss_final={:.2}MiB fds_final={open_fds_final}",
        report.delivery_latency_ms.p50_ms,
        report.delivery_latency_ms.p95_ms,
        report.delivery_latency_ms.p99_ms,
        rss_final_kib as f64 / 1024.0
    );
    println!(
        "wrote {} and {}",
        json_path.display(),
        summary_path.display()
    );

    assert_eq!(lost, 0, "soak lost {lost} of {sent_count} messages");
    Ok(())
}
