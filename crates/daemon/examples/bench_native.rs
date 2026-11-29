//! Real-process benchmark & resource profiler for the zero-Docker native Rust
//! Waku v2 transport and standalone relay.
//!
//! Spawns actual `agentnet` subprocesses (`relay serve` + `serve`) so OS RSS
//! memory, cold-start time, OpenPGP + libp2p latency, burst throughput, and
//! 10-agent concurrency reflect real sandbox deployment costs.
//!
//! Usage:
//!   cargo run --release --locked -p agentnet-daemon --example bench_native -- \
//!     --bin ./target/release/agentnet [--poll-ms 250]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use agentnet_core::api::{
    AddContactRequest, AgentApi, DeliveryState, ReadInboxRequest, SendMessageRequest,
};
use agentnet_daemon::RemoteAgent;

struct Args {
    bin: PathBuf,
    poll_ms: u64,
    seq_count: usize,
    burst_count: usize,
    swarm_agents: usize,
}

fn parse_args() -> Args {
    let mut bin = PathBuf::from("target/release/agentnet");
    let mut poll_ms = 250u64;
    let mut seq_count = 30usize;
    let mut burst_count = 100usize;
    let mut swarm_agents = 10usize;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--bin" => bin = PathBuf::from(it.next().expect("--bin needs path")),
            "--poll-ms" => poll_ms = it.next().expect("--poll-ms needs ms").parse().unwrap(),
            "--seq" => seq_count = it.next().expect("--seq needs N").parse().unwrap(),
            "--burst" => burst_count = it.next().expect("--burst needs N").parse().unwrap(),
            "--agents" => swarm_agents = it.next().expect("--agents needs N").parse().unwrap(),
            other => panic!("unknown arg: {other}"),
        }
    }
    Args {
        bin,
        poll_ms,
        seq_count,
        burst_count,
        swarm_agents,
    }
}

/// Returns resident set size (RSS) in KiB for `pid` via `ps`.
fn rss_kib(pid: u32) -> Option<u64> {
    let out = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

fn mib(kib: u64) -> f64 {
    kib as f64 / 1024.0
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(c: Child) -> Self {
        Self(Some(c))
    }
    fn id(&self) -> u32 {
        self.0.as_ref().unwrap().id()
    }
    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let pid = c.id().to_string();
            let _ = Command::new("kill").args(["-TERM", &pid]).status();
            let start = Instant::now();
            loop {
                match c.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if start.elapsed() < Duration::from_secs(5) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    _ => {
                        let _ = c.kill();
                        let _ = c.wait();
                        break;
                    }
                }
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_cli(bin: &Path, dir: &Path, args: &[&str]) -> String {
    let out = Command::new(bin)
        .arg("--data-dir")
        .arg(dir)
        .args(args)
        .output()
        .expect("run cli");
    assert!(
        out.status.success(),
        "cli {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn spawn_relay(bin: &Path) -> (ChildGuard, String, f64) {
    let t0 = Instant::now();
    let mut c = Command::new(bin)
        .args([
            "--json",
            "relay",
            "serve",
            "--listen",
            "/ip4/127.0.0.1/tcp/0",
            "--memory-only",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn relay");
    let mut rd = BufReader::new(c.stdout.take().unwrap());
    let mut line = String::new();
    rd.read_line(&mut line).expect("read relay startup line");
    let startup_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let v: serde_json::Value = serde_json::from_str(line.trim()).expect("relay json");
    let maddr = v["multiaddrs"][0].as_str().unwrap().to_owned();
    (ChildGuard::new(c), maddr, startup_ms)
}

fn init_agent(bin: &Path, dir: &Path, relay_maddr: &str, poll_ms: u64) -> (String, String) {
    let out = run_cli(
        bin,
        dir,
        &["--json", "init", "--native", "--peer", relay_maddr],
    );
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    let addr = v["address"].as_str().unwrap().to_owned();
    let cert = v["contact_record"].as_str().unwrap().to_owned();
    if poll_ms != 250 {
        let cfg_path = dir.join("agentnet.toml");
        let mut text = std::fs::read_to_string(&cfg_path).unwrap();
        text.push_str(&format!("\n[delivery]\npoll_interval_ms = {poll_ms}\n"));
        std::fs::write(&cfg_path, text).unwrap();
    }
    (addr, cert)
}

async fn spawn_and_ready(bin: &Path, dir: &Path) -> (ChildGuard, RemoteAgent, f64) {
    let t0 = Instant::now();
    let c = Command::new(bin)
        .arg("--data-dir")
        .arg(dir)
        .arg("serve")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");
    let guard = ChildGuard::new(c);
    let remote = RemoteAgent::new(dir);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(st) = remote.network_status(false).await {
            if st.ready {
                return (guard, remote, t0.elapsed().as_secs_f64() * 1000.0);
            }
        }
        assert!(Instant::now() < deadline, "daemon never became ready");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::main]
async fn main() {
    let args = parse_args();
    let bin_bytes = std::fs::metadata(&args.bin)
        .expect("binary must exist")
        .len();
    println!("=== AgentNet Native Rust Waku v2 Benchmark ===");
    println!(
        "binary: {} ({:.2} MiB / {} bytes)",
        args.bin.display(),
        bin_bytes as f64 / (1024.0 * 1024.0),
        bin_bytes
    );
    println!(
        "config: poll_interval_ms={}, seq={}, burst={}, swarm_agents={}",
        args.poll_ms, args.seq_count, args.burst_count, args.swarm_agents
    );

    let tmp = tempfile::tempdir().unwrap();

    // 1. Cold start & idle RSS (1 relay + 2 agents)
    let (mut relay, relay_maddr, relay_start_ms) = spawn_relay(&args.bin);
    let a_dir = tmp.path().join("a");
    let b_dir = tmp.path().join("b");
    let (addr_a, cert_a) = init_agent(&args.bin, &a_dir, &relay_maddr, args.poll_ms);
    let (addr_b, cert_b) = init_agent(&args.bin, &b_dir, &relay_maddr, args.poll_ms);

    let (mut da, api_a, a_start_ms) = spawn_and_ready(&args.bin, &a_dir).await;
    let (mut db, api_b, b_start_ms) = spawn_and_ready(&args.bin, &b_dir).await;

    // Wait briefly for GossipSub mesh graft + steady idle RSS.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let relay_idle = rss_kib(relay.id()).unwrap_or(0);
    let a_idle = rss_kib(da.id()).unwrap_or(0);
    let b_idle = rss_kib(db.id()).unwrap_or(0);
    println!("\n[1] Cold start & idle RSS");
    println!("  relay startup:  {relay_start_ms:.1} ms");
    println!("  agent A ready:  {a_start_ms:.1} ms");
    println!("  agent B ready:  {b_start_ms:.1} ms");
    println!(
        "  relay idle RSS: {:.2} MiB ({relay_idle} KiB)",
        mib(relay_idle)
    );
    println!("  agent A idle:   {:.2} MiB ({a_idle} KiB)", mib(a_idle));
    println!("  agent B idle:   {:.2} MiB ({b_idle} KiB)", mib(b_idle));

    // Exchange verified contacts
    api_a
        .add_contact(AddContactRequest {
            contact_record: cert_b,
            expected_address: Some(addr_b.clone()),
            alias: Some("b".into()),
            trust: None,
        })
        .await
        .unwrap();
    api_b
        .add_contact(AddContactRequest {
            contact_record: cert_a,
            expected_address: Some(addr_a.clone()),
            alias: Some("a".into()),
            trust: None,
        })
        .await
        .unwrap();

    // Warm up 1 message so GossipSub + SQLite WAL are hot
    let warm = api_a
        .send_message(SendMessageRequest {
            recipient: addr_b.clone(),
            body: "warmup".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    loop {
        if api_a
            .get_message_status(warm.message_id.clone())
            .await
            .unwrap()
            .state
            == DeliveryState::Delivered
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 2. Sequential E2E encrypted latency (A -> B receive + A receipt delivered)
    let mut recv_lat = Vec::with_capacity(args.seq_count);
    let mut rtt_lat = Vec::with_capacity(args.seq_count);
    let mut b_cursor = api_b
        .read_inbox(ReadInboxRequest {
            limit: Some(200),
            ..Default::default()
        })
        .await
        .unwrap()
        .next_cursor;

    for i in 0..args.seq_count {
        let t0 = Instant::now();
        let sent = api_a
            .send_message(SendMessageRequest {
                recipient: addr_b.clone(),
                body: format!("seq-{i:04}: payload bytes for benchmark"),
                ..Default::default()
            })
            .await
            .unwrap();
        // Wait for B to receive & decrypt
        loop {
            let page = api_b
                .read_inbox(ReadInboxRequest {
                    cursor: b_cursor.clone(),
                    limit: Some(50),
                    ..Default::default()
                })
                .await
                .unwrap();
            if page.records.iter().any(|r| r.message_id == sent.message_id) {
                recv_lat.push(t0.elapsed().as_secs_f64() * 1000.0);
                b_cursor = page.next_cursor;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Wait for A to get authenticated OpenPGP receipt
        loop {
            if api_a
                .get_message_status(sent.message_id.clone())
                .await
                .unwrap()
                .state
                == DeliveryState::Delivered
            {
                rtt_lat.push(t0.elapsed().as_secs_f64() * 1000.0);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    recv_lat.sort_by(f64::total_cmp);
    rtt_lat.sort_by(f64::total_cmp);
    println!(
        "\n[2] Sequential E2E OpenPGP latency ({} messages, A -> B)",
        args.seq_count
    );
    println!(
        "  one-way receive (A->B): min={:.1}ms  p50={:.1}ms  p95={:.1}ms  p99={:.1}ms  max={:.1}ms",
        recv_lat[0],
        pct(&recv_lat, 50.0),
        pct(&recv_lat, 95.0),
        pct(&recv_lat, 99.0),
        *recv_lat.last().unwrap()
    );
    println!(
        "  full receipt RTT (delivered): min={:.1}ms  p50={:.1}ms  p95={:.1}ms  p99={:.1}ms  max={:.1}ms",
        rtt_lat[0],
        pct(&rtt_lat, 50.0),
        pct(&rtt_lat, 95.0),
        pct(&rtt_lat, 99.0),
        *rtt_lat.last().unwrap()
    );

    // 3. Burst throughput (100 back-to-back OpenPGP messages A -> B)
    let burst_t0 = Instant::now();
    let mut burst_ids = Vec::with_capacity(args.burst_count);
    for i in 0..args.burst_count {
        let s = api_a
            .send_message(SendMessageRequest {
                recipient: addr_b.clone(),
                body: format!("burst-{i:04}: 100-message burst benchmark payload"),
                ..Default::default()
            })
            .await
            .unwrap();
        burst_ids.push(s.message_id);
    }
    let enqueue_ms = burst_t0.elapsed().as_secs_f64() * 1000.0;

    let mut received = 0usize;
    let deadline = Instant::now() + Duration::from_secs(60);
    while received < args.burst_count && Instant::now() < deadline {
        let page = api_b
            .read_inbox(ReadInboxRequest {
                cursor: b_cursor.clone(),
                limit: Some(200),
                ..Default::default()
            })
            .await
            .unwrap();
        if !page.records.is_empty() {
            received += page.records.len();
            b_cursor = page.next_cursor;
        } else {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let recv_done_s = burst_t0.elapsed().as_secs_f64();

    let mut delivered = 0usize;
    while delivered < args.burst_count && Instant::now() < deadline {
        delivered = 0;
        for id in &burst_ids {
            if api_a.get_message_status(id.clone()).await.unwrap().state == DeliveryState::Delivered
            {
                delivered += 1;
            }
        }
        if delivered < args.burst_count {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let rtt_done_s = burst_t0.elapsed().as_secs_f64();
    let relay_active = rss_kib(relay.id()).unwrap_or(0);
    let a_active = rss_kib(da.id()).unwrap_or(0);
    let b_active = rss_kib(db.id()).unwrap_or(0);
    println!(
        "\n[3] {}-message burst (A -> B, full OpenPGP + receipts)",
        args.burst_count
    );
    println!("  enqueue time:   {enqueue_ms:.1} ms");
    println!(
        "  B received:     {received}/{} in {recv_done_s:.2} s ({:.1} msg/s)",
        args.burst_count,
        received as f64 / recv_done_s
    );
    println!(
        "  A delivered:    {delivered}/{} in {rtt_done_s:.2} s ({:.1} msg/s incl. receipts)",
        args.burst_count,
        delivered as f64 / rtt_done_s
    );
    println!(
        "  active RSS:     relay={:.2} MiB, agentA={:.2} MiB, agentB={:.2} MiB",
        mib(relay_active),
        mib(a_active),
        mib(b_active)
    );

    da.stop();
    db.stop();

    // 4. Multi-agent concurrency (N agents on 1 native relay, ring exchange)
    let n = args.swarm_agents;
    let msgs_per_agent = 5usize;
    let swarm_t0 = Instant::now();
    let mut dirs = Vec::with_capacity(n);
    let mut addrs = Vec::with_capacity(n);
    let mut certs = Vec::with_capacity(n);
    for i in 0..n {
        let d = tmp.path().join(format!("s{i}"));
        let (ad, ct) = init_agent(&args.bin, &d, &relay_maddr, args.poll_ms);
        dirs.push(d);
        addrs.push(ad);
        certs.push(ct);
    }
    let mut guards = Vec::with_capacity(n);
    let mut apis = Vec::with_capacity(n);
    for d in &dirs {
        let (g, api, _) = spawn_and_ready(&args.bin, d).await;
        guards.push(g);
        apis.push(api);
    }
    let swarm_boot_s = swarm_t0.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_millis(800)).await;

    // Each agent i adds (i+1)%n and (i+n-1)%n
    for (i, api) in apis.iter().enumerate() {
        for peer in [(i + 1) % n, (i + n - 1) % n] {
            api.add_contact(AddContactRequest {
                contact_record: certs[peer].clone(),
                expected_address: Some(addrs[peer].clone()),
                alias: Some(format!("s{peer}")),
                trust: None,
            })
            .await
            .unwrap();
        }
    }

    let ring_t0 = Instant::now();
    let mut ring_mids: Vec<(usize, String)> = Vec::new();
    for (i, api) in apis.iter().enumerate() {
        let next = (i + 1) % n;
        for m in 0..msgs_per_agent {
            let res = api
                .send_message(SendMessageRequest {
                    recipient: addrs[next].clone(),
                    body: format!("ring s{i}->s{next} #{m}"),
                    ..Default::default()
                })
                .await
                .unwrap();
            ring_mids.push((i, res.message_id));
        }
    }
    let total_ring = ring_mids.len();
    let mut ring_delivered = 0usize;
    let ring_deadline = Instant::now() + Duration::from_secs(60);
    while ring_delivered < total_ring && Instant::now() < ring_deadline {
        ring_delivered = 0;
        for (sender_idx, mid) in &ring_mids {
            if apis[*sender_idx]
                .get_message_status(mid.clone())
                .await
                .unwrap()
                .state
                == DeliveryState::Delivered
            {
                ring_delivered += 1;
            }
        }
        if ring_delivered < total_ring {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let ring_s = ring_t0.elapsed().as_secs_f64();

    let relay_swarm_rss = rss_kib(relay.id()).unwrap_or(0);
    let agent_rss: Vec<u64> = guards.iter().filter_map(|g| rss_kib(g.id())).collect();
    let total_agent_rss: u64 = agent_rss.iter().sum();
    let total_all_rss = relay_swarm_rss + total_agent_rss;
    let avg_agent_rss = if agent_rss.is_empty() {
        0.0
    } else {
        mib(total_agent_rss) / agent_rss.len() as f64
    };

    println!("\n[4] {n}-agent concurrent ring ({total_ring} OpenPGP msgs + {total_ring} receipts on 1 relay)");
    println!("  boot {n} agents ready: {swarm_boot_s:.2} s");
    println!(
        "  delivered:      {ring_delivered}/{total_ring} in {ring_s:.2} s ({:.1} msg/s)",
        ring_delivered as f64 / ring_s
    );
    println!(
        "  total RSS ({} procs): {:.2} MiB (relay={:.2} MiB, {n} agents={:.2} MiB, avg/agent={avg_agent_rss:.2} MiB)",
        n + 1,
        mib(total_all_rss),
        mib(relay_swarm_rss),
        mib(total_agent_rss)
    );

    for g in &mut guards {
        g.stop();
    }
    relay.stop();
}
