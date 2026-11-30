//! Pure-Rust libp2p Waku v2 client transport and standalone relay (no Docker).
//!
//! Implements [`crate::Transport`] directly over `rust-libp2p` using the Waku v2
//! wire protocols:
//! - `/vac/waku/relay/2.0.0` (GossipSub v1.1, Anonymous, SHA-256 message IDs)
//! - `/vac/waku/metadata/1.0.0` (cluster/shard handshake)
//! - `/vac/waku/store-query/3.0.0` (history recovery)
//!
//! Security properties:
//! - In private mode, `libp2p-dns` is not wired into the transport stack (zero
//!   DNS egress by construction) and `libp2p-allow-block-list` enforces the peer
//!   allowlist **preventively** at connection admission.
//! - Active `/ipfs/ping/1.0.0` keepalives detect half-open TCP paths.
//! - No REST polling, no 50-slot destructive receive cache, no Docker sidecar.

mod behaviour;
mod config;
pub mod metrics;
pub mod proto;
mod relay;
pub mod store_db;

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use libp2p::gossipsub;
use libp2p::ping;
use libp2p::request_response::{self, OutboundRequestId};
use libp2p::swarm::SwarmEvent;
use libp2p::PeerId;
use prost::Message;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use config::{
    generate_node_key, keypair_from_hex_or_random, multiaddr_is_loopback,
    multiaddr_str_is_loopback, NativeRelayConfig, NativeWakuConfig,
};
pub use metrics::{MetricsServer, RelayMetrics, RelayMetricsConfig, RelayMetricsSnapshot};
pub use relay::NativeWakuRelay;
pub use store_db::StoreStats;

use behaviour::{build_behaviour, build_swarm, WakuBehaviourEvent};
use config::ValidatedPeer;
use proto::{
    StoreQueryRequest, StoreQueryResponse, WakuMessage, WakuMetadataMessage, MAX_WAKU_META_BYTES,
};

/// Shared aggregate byte budget across all live inbound topic queues (16 MiB).
const MAX_TOTAL_QUEUE_BYTES: usize = 16 * 1024 * 1024;

use crate::waku_common::{
    hex, max_payload_for, next_timestamp_ns, parse_hash, waku_message_hash, NetworkMode,
    MAX_HISTORY_WINDOW_NS,
};
use crate::{
    ContentTopic, FrameSource, HistoryPage, HistoryQuery, InboundFrame, PeerInfo, PublishReceipt,
    Transport, TransportError, TransportStatus,
};

enum Cmd {
    Publish {
        data: Vec<u8>,
        reply: oneshot::Sender<Result<(), TransportError>>,
    },
    StoreQuery {
        peer: Option<PeerId>,
        request: Box<StoreQueryRequest>,
        reply: oneshot::Sender<Result<StoreQueryResponse, TransportError>>,
    },
    Status {
        reply: oneshot::Sender<TransportStatus>,
    },
}

#[derive(Default)]
struct SharedQueues {
    subscribed: HashSet<ContentTopic>,
    queues: HashMap<ContentTopic, VecDeque<InboundFrame>>,
    topic_bytes: HashMap<ContentTopic, usize>,
    total_bytes: usize,
}

/// Counters exposed by [`NativeWakuTransport::metrics`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NativeWakuMetrics {
    /// Frames dropped because a per-topic queue hit `max_topic_queue`.
    pub queue_dropped: u64,
    /// Store entries skipped because the recomputed hash differed from the relay's.
    pub hash_mismatches: u64,
    /// Malformed protobuf frames ignored.
    pub malformed_skipped: u64,
    /// Dial / redial attempts issued to static peers.
    pub dials: u64,
}

#[derive(Default)]
struct Counters {
    queue_dropped: AtomicU64,
    hash_mismatches: AtomicU64,
    malformed_skipped: AtomicU64,
    dials: AtomicU64,
}

/// Pure-Rust libp2p Waku v2 [`Transport`] implementation (zero Docker).
pub struct NativeWakuTransport {
    cfg: NativeWakuConfig,
    peer_id: PeerId,
    pubsub: String,
    cmd_tx: mpsc::Sender<Cmd>,
    shared: Arc<StdMutex<SharedQueues>>,
    inbound_notify: Arc<Notify>,
    recovery_needed: Arc<AtomicBool>,
    counters: Arc<Counters>,
    req_seq: AtomicU64,
    cancel: CancellationToken,
    _task: JoinHandle<()>,
}

impl NativeWakuTransport {
    /// Validates `cfg` (failing closed in private mode) and starts the embedded
    /// libp2p Swarm background task.
    pub async fn start(cfg: NativeWakuConfig) -> Result<Self, TransportError> {
        let parsed = cfg.validate_parsed()?;
        let keypair = keypair_from_hex_or_random(cfg.node_key_hex.as_deref())?;
        let peer_id = PeerId::from(keypair.public());

        let allowed_slice = if cfg.audits_peers() {
            Some(parsed.allowed_peers.as_slice())
        } else {
            None
        };
        let pubsub = cfg.pubsub_topic();
        let behaviour = build_behaviour(
            &keypair,
            allowed_slice,
            &pubsub,
            cfg.max_message_bytes,
            cfg.request_timeout,
            false,
        )?;
        // Private mode builds the transport WITHOUT libp2p-dns or websocket
        // (zero DNS egress). Public mode enables TCP + DNS + WebSocket (ws/wss).
        let enable_dns = cfg.mode == NetworkMode::Public;
        let mut swarm = build_swarm(keypair, behaviour, enable_dns).await?;

        let gs_topic = gossipsub::IdentTopic::new(pubsub.clone());
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&gs_topic)
            .map_err(|e| TransportError::Protocol(format!("gossipsub subscribe: {e}")))?;

        for la in &parsed.listen_addrs {
            swarm
                .listen_on(la.clone())
                .map_err(|e| TransportError::Unavailable(format!("listen on {la}: {e}")))?;
        }

        let shared = Arc::new(StdMutex::new(SharedQueues::default()));
        let inbound_notify = Arc::new(Notify::new());
        let recovery_needed = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::default());
        let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>(256);
        let cancel = CancellationToken::new();

        let task = tokio::spawn(run_swarm_loop(SwarmCtx {
            swarm,
            cfg: cfg.clone(),
            pubsub: pubsub.clone(),
            gs_topic,
            allowed_peers: parsed.allowed_peers.into_iter().collect(),
            static_peers: parsed.static_peers,
            store_peer: parsed.store_peer,
            cmd_rx,
            shared: shared.clone(),
            inbound_notify: inbound_notify.clone(),
            recovery_needed: recovery_needed.clone(),
            counters: counters.clone(),
            cancel: cancel.clone(),
        }));

        Ok(Self {
            cfg,
            peer_id,
            pubsub,
            cmd_tx,
            shared,
            inbound_notify,
            recovery_needed,
            counters,
            req_seq: AtomicU64::new(1),
            cancel,
            _task: task,
        })
    }

    /// This client node's libp2p [`PeerId`].
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// The configuration in use.
    pub fn config(&self) -> &NativeWakuConfig {
        &self.cfg
    }

    /// The pubsub topic `/waku/2/rs/<cluster>/<shard>`.
    pub fn pubsub_topic(&self) -> &str {
        &self.pubsub
    }

    /// Snapshot of transport counters.
    pub fn metrics(&self) -> NativeWakuMetrics {
        NativeWakuMetrics {
            queue_dropped: self.counters.queue_dropped.load(Ordering::Relaxed),
            hash_mismatches: self.counters.hash_mismatches.load(Ordering::Relaxed),
            malformed_skipped: self.counters.malformed_skipped.load(Ordering::Relaxed),
            dials: self.counters.dials.load(Ordering::Relaxed),
        }
    }
}

impl Drop for NativeWakuTransport {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct SwarmCtx {
    swarm: libp2p::Swarm<behaviour::WakuBehaviour>,
    cfg: NativeWakuConfig,
    pubsub: String,
    gs_topic: gossipsub::IdentTopic,
    allowed_peers: HashSet<PeerId>,
    static_peers: Vec<ValidatedPeer>,
    store_peer: Option<ValidatedPeer>,
    cmd_rx: mpsc::Receiver<Cmd>,
    shared: Arc<StdMutex<SharedQueues>>,
    inbound_notify: Arc<Notify>,
    recovery_needed: Arc<AtomicBool>,
    counters: Arc<Counters>,
    cancel: CancellationToken,
}

fn push_frame(
    shared: &StdMutex<SharedQueues>,
    inbound_notify: &Notify,
    recovery_needed: &AtomicBool,
    counters: &Counters,
    max_queue: usize,
    frame: InboundFrame,
) {
    let mut dropped = 0u64;
    let pushed = {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        if !g.subscribed.contains(&frame.topic) {
            false
        } else {
            let topic = frame.topic.clone();
            let incoming_bytes = frame.payload.len();
            // 1. Apply mandatory per-topic count replacement FIRST so replacing
            // the oldest frame in a full topic does not needlessly evict a frame
            // from a different quiet topic when the replacement fits in place.
            let mut per_topic_evicted = 0usize;
            if let Some(q) = g.queues.get_mut(&topic) {
                while q.len() >= max_queue {
                    if let Some(evicted) = q.pop_front() {
                        per_topic_evicted = per_topic_evicted.saturating_add(evicted.payload.len());
                        dropped += 1;
                    }
                }
            }
            if per_topic_evicted > 0 {
                g.total_bytes = g.total_bytes.saturating_sub(per_topic_evicted);
                if let Some(tb) = g.topic_bytes.get_mut(&topic) {
                    *tb = tb.saturating_sub(per_topic_evicted);
                }
            }
            // 2. Enforce shared aggregate byte budget across all topic queues.
            // Evict from whichever non-empty topic currently consumes the most
            // bytes (preferring non-inbox topics on tie) so a flooded discovery
            // topic cannot wipe quiet inbox queues.
            while g.total_bytes.saturating_add(incoming_bytes) > MAX_TOTAL_QUEUE_BYTES {
                let victim_topic = g
                    .queues
                    .iter()
                    .filter(|(_, q)| !q.is_empty())
                    .max_by(|(ta, _), (tb, _)| {
                        let ba = g.topic_bytes.get(*ta).copied().unwrap_or(0);
                        let bb = g.topic_bytes.get(*tb).copied().unwrap_or(0);
                        let a_non_inbox = !ta.as_str().contains("/inbox-");
                        let b_non_inbox = !tb.as_str().contains("/inbox-");
                        ba.cmp(&bb)
                            .then_with(|| a_non_inbox.cmp(&b_non_inbox))
                            .then_with(|| ta.as_str().cmp(tb.as_str()))
                    })
                    .map(|(t, _)| t.clone());
                let Some(vt) = victim_topic else {
                    break;
                };
                if let Some(evicted) = g.queues.get_mut(&vt).and_then(VecDeque::pop_front) {
                    let ev_len = evicted.payload.len();
                    g.total_bytes = g.total_bytes.saturating_sub(ev_len);
                    if let Some(tb) = g.topic_bytes.get_mut(&vt) {
                        *tb = tb.saturating_sub(ev_len);
                    }
                    dropped += 1;
                }
            }
            g.queues.entry(topic.clone()).or_default().push_back(frame);
            let tb = g.topic_bytes.entry(topic).or_insert(0);
            *tb = tb.saturating_add(incoming_bytes);
            g.total_bytes = g.total_bytes.saturating_add(incoming_bytes);
            true
        }
    };
    if dropped > 0 {
        counters.queue_dropped.fetch_add(dropped, Ordering::Relaxed);
        recovery_needed.store(true, Ordering::SeqCst);
        tracing::warn!(
            dropped,
            "native transport live inbound queue overflow; scheduling history recovery"
        );
    }
    if pushed {
        inbound_notify.notify_one();
    }
}

fn dial_static_peers(ctx: &mut SwarmCtx, connected: &HashSet<PeerId>) {
    let mut targets: Vec<&ValidatedPeer> = ctx.static_peers.iter().collect();
    if let Some(sp) = &ctx.store_peer {
        if !targets.iter().any(|t| t.peer_id == sp.peer_id) {
            targets.push(sp);
        }
    }
    for peer in targets {
        if connected.contains(&peer.peer_id) {
            continue;
        }
        ctx.swarm
            .add_peer_address(peer.peer_id, peer.dial_addr.clone());
        let opts = libp2p::swarm::dial_opts::DialOpts::peer_id(peer.peer_id)
            .addresses(vec![peer.dial_addr.clone()])
            .condition(libp2p::swarm::dial_opts::PeerCondition::DisconnectedAndNotDialing)
            .build();
        if ctx.swarm.dial(opts).is_ok() {
            ctx.counters.dials.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn sanitize_dial_err(e: &impl std::fmt::Display) -> String {
    e.to_string()
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

fn mark_verified(
    verified_peers: &mut HashSet<PeerId>,
    peer: PeerId,
    recovery_needed: &AtomicBool,
    inbound_notify: &Notify,
) {
    let was_empty = verified_peers.is_empty();
    verified_peers.insert(peer);
    if was_empty {
        recovery_needed.store(true, Ordering::SeqCst);
        inbound_notify.notify_one();
    }
}

async fn run_swarm_loop(mut ctx: SwarmCtx) {
    let mut connected: HashSet<PeerId> = HashSet::new();
    let mut verified_peers: HashSet<PeerId> = HashSet::new();
    let mut last_dial_error: Option<String> = None;
    let mut pending_store: HashMap<
        OutboundRequestId,
        oneshot::Sender<Result<StoreQueryResponse, TransportError>>,
    > = HashMap::new();

    // Dial immediately on startup.
    dial_static_peers(&mut ctx, &connected);

    let mut redial_tick = tokio::time::interval(ctx.cfg.redial_interval);
    redial_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    redial_tick.tick().await;

    loop {
        tokio::select! {
            _ = ctx.cancel.cancelled() => {
                break;
            }
            _ = redial_tick.tick() => {
                dial_static_peers(&mut ctx, &connected);
            }
            cmd = ctx.cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    Cmd::Publish { data, reply } => {
                        if verified_peers.is_empty() {
                            let _ = reply.send(Err(TransportError::Unavailable(
                                "no metadata-verified relay peers".into()
                            )));
                            continue;
                        }
                        let res = ctx.swarm
                            .behaviour_mut()
                            .gossipsub
                            .publish(ctx.gs_topic.clone(), data)
                            .map(|_| ())
                            .map_err(|e| match e {
                                gossipsub::PublishError::Duplicate => {
                                    // Identical frame already seen in mesh; treat as accepted.
                                    TransportError::Protocol("duplicate".into())
                                }
                                gossipsub::PublishError::NoPeersSubscribedToTopic => {
                                    TransportError::Unavailable(
                                        "no mesh peers subscribed to Waku pubsub topic yet".into()
                                    )
                                }
                                other => TransportError::Unavailable(format!("gossipsub publish: {other}")),
                            });
                        let res = match res {
                            Err(TransportError::Protocol(ref s)) if s == "duplicate" => Ok(()),
                            other => other,
                        };
                        let _ = reply.send(res);
                    }
                    Cmd::StoreQuery { peer, request, reply } => {
                        let target = peer
                            .or_else(|| ctx.store_peer.as_ref().map(|p| p.peer_id))
                            .or_else(|| {
                                ctx.static_peers
                                    .iter()
                                    .find(|p| verified_peers.contains(&p.peer_id))
                                    .map(|p| p.peer_id)
                            })
                            .or_else(|| {
                                if ctx.cfg.audits_peers() {
                                    None
                                } else {
                                    verified_peers.iter().next().copied()
                                }
                            });
                        match target {
                            Some(pid) if verified_peers.contains(&pid) => {
                                let id = ctx.swarm
                                    .behaviour_mut()
                                    .store
                                    .send_request(&pid, *request);
                                pending_store.insert(id, reply);
                            }
                            _ => {
                                let _ = reply.send(Err(TransportError::HistoryUnavailable(
                                    "no verified Store peer connected".into()
                                )));
                            }
                        }
                    }
                    Cmd::Status { reply } => {
                        let audits = ctx.cfg.audits_peers();
                        let mut known: HashSet<PeerId> = connected.clone();
                        for sp in &ctx.static_peers {
                            known.insert(sp.peer_id);
                        }
                        let mut peers: Vec<PeerInfo> = known
                            .into_iter()
                            .map(|pid| PeerInfo {
                                peer_id: pid.to_string(),
                                connected: connected.contains(&pid),
                                allowed: !audits || ctx.allowed_peers.contains(&pid),
                            })
                            .collect();
                        peers.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
                        let foreign = peers.iter().any(|p| p.connected && !p.allowed);
                        let isolation_violation = if foreign {
                            Some("connected peer outside allowlist".into())
                        } else {
                            None
                        };
                        let ready = isolation_violation.is_none()
                            && !connected.is_empty()
                            && !verified_peers.is_empty();
                        let detail = if let Some(ref v) = isolation_violation {
                            format!("native libp2p isolation violation: {v}")
                        } else if ready {
                            format!(
                                "native libp2p ready ({} verified peer(s), {})",
                                verified_peers.len(),
                                ctx.pubsub
                            )
                        } else if !connected.is_empty() {
                            "native libp2p connected; awaiting Waku metadata handshake".into()
                        } else if let Some(ref err) = last_dial_error {
                            format!("native libp2p waiting for relay peer (last dial error: {err})")
                        } else {
                            "native libp2p waiting for relay peer connection".into()
                        };
                        let _ = reply.send(TransportStatus {
                            ready,
                            peers,
                            isolation_violation,
                            detail,
                        });
                    }
                }
            }
            event = ctx.swarm.select_next_some() => {
                match event {
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        connected.insert(peer_id);
                        last_dial_error = None;
                        ctx.swarm.behaviour_mut().metadata.send_request(
                            &peer_id,
                            WakuMetadataMessage::single(ctx.cfg.cluster_id, ctx.cfg.shard),
                        );
                    }
                    SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
                        if num_established == 0 {
                            connected.remove(&peer_id);
                            verified_peers.remove(&peer_id);
                        }
                    }
                    SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                        let msg = sanitize_dial_err(&error);
                        tracing::debug!(?peer_id, error = %msg, "native libp2p dial failed");
                        last_dial_error = Some(msg);
                    }
                    SwarmEvent::Behaviour(WakuBehaviourEvent::Ping(ping::Event {
                        peer,
                        connection,
                        result,
                    })) => match result {
                        Ok(_) => {}
                        Err(ping::Failure::Unsupported) => {
                            tracing::debug!(%peer, ?connection, "peer does not support libp2p ping");
                        }
                        Err(err) => {
                            // libp2p-ping 0.48 already swallows the first consecutive
                            // failure internally, so any emitted Err indicates >=2
                            // consecutive ping failures (including substream negotiation
                            // timeout after a silent blackhole). Close immediately.
                            tracing::warn!(
                                %peer,
                                ?connection,
                                error = %err,
                                "closing stale client connection after ping failure"
                            );
                            let _ = ctx.swarm.close_connection(connection);
                        }
                    },
                    SwarmEvent::Behaviour(WakuBehaviourEvent::Metadata(ev)) => match ev {
                        request_response::Event::Message { peer, message, .. } => {
                            match message {
                                request_response::Message::Request { request, channel, .. } => {
                                    let ok = request.supports(ctx.cfg.cluster_id, ctx.cfg.shard);
                                    let _ = ctx.swarm.behaviour_mut().metadata.send_response(
                                        channel,
                                        WakuMetadataMessage::single(ctx.cfg.cluster_id, ctx.cfg.shard),
                                    );
                                    if ok {
                                        mark_verified(
                                            &mut verified_peers,
                                            peer,
                                            &ctx.recovery_needed,
                                            &ctx.inbound_notify,
                                        );
                                    } else {
                                        tracing::warn!(%peer, "disconnecting peer with mismatched Waku cluster/shard");
                                        verified_peers.remove(&peer);
                                        let _ = ctx.swarm.disconnect_peer_id(peer);
                                    }
                                }
                                request_response::Message::Response { response, .. } => {
                                    if response.supports(ctx.cfg.cluster_id, ctx.cfg.shard) {
                                        mark_verified(
                                            &mut verified_peers,
                                            peer,
                                            &ctx.recovery_needed,
                                            &ctx.inbound_notify,
                                        );
                                    } else {
                                        tracing::warn!(%peer, "disconnecting peer with mismatched Waku cluster/shard");
                                        verified_peers.remove(&peer);
                                        let _ = ctx.swarm.disconnect_peer_id(peer);
                                    }
                                }
                            }
                        }
                        request_response::Event::OutboundFailure { peer, error, .. } => {
                            tracing::warn!(
                                %peer,
                                error = %error,
                                "disconnecting peer after Waku metadata handshake failure"
                            );
                            verified_peers.remove(&peer);
                            let _ = ctx.swarm.disconnect_peer_id(peer);
                        }
                        _ => {}
                    },
                    SwarmEvent::Behaviour(WakuBehaviourEvent::Gossipsub(
                        gossipsub::Event::Message { message, .. }
                    )) => {
                        if message.topic.as_str() != ctx.pubsub {
                            continue;
                        }
                        if message.data.len() > ctx.cfg.max_message_bytes {
                            ctx.counters.malformed_skipped.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        match WakuMessage::decode(message.data.as_slice()) {
                            Ok(wmsg) => {
                                if wmsg.meta.as_deref().map_or(0, <[u8]>::len) > MAX_WAKU_META_BYTES {
                                    ctx.counters.malformed_skipped.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                let Ok(topic) = ContentTopic::new(wmsg.content_topic.clone()) else {
                                    ctx.counters.malformed_skipped.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                };
                                let ts = wmsg.timestamp.unwrap_or(0);
                                let tid = waku_message_hash(
                                    &ctx.pubsub,
                                    &wmsg.payload,
                                    topic.as_str(),
                                    wmsg.meta.as_deref().unwrap_or(&[]),
                                    ts,
                                );
                                push_frame(
                                    &ctx.shared,
                                    &ctx.inbound_notify,
                                    &ctx.recovery_needed,
                                    &ctx.counters,
                                    ctx.cfg.max_topic_queue,
                                    InboundFrame {
                                        topic,
                                        payload: wmsg.payload,
                                        timestamp_ns: ts,
                                        transport_id: tid,
                                        source: FrameSource::Live,
                                    },
                                );
                            }
                            Err(_) => {
                                ctx.counters.malformed_skipped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    SwarmEvent::Behaviour(WakuBehaviourEvent::Store(
                        request_response::Event::Message {
                            message: request_response::Message::Response { request_id, response },
                            ..
                        }
                    )) => {
                        if let Some(tx) = pending_store.remove(&request_id) {
                            let _ = tx.send(Ok(response));
                        }
                    }
                    SwarmEvent::Behaviour(WakuBehaviourEvent::Store(
                        request_response::Event::OutboundFailure { request_id, error, .. }
                    )) => {
                        if let Some(tx) = pending_store.remove(&request_id) {
                            let _ = tx.send(Err(TransportError::HistoryUnavailable(
                                format!("store query failed: {error}")
                            )));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

#[async_trait]
impl Transport for NativeWakuTransport {
    async fn subscribe(&self, topic: &ContentTopic) -> Result<(), TransportError> {
        let mut g = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        g.subscribed.insert(topic.clone());
        g.queues.entry(topic.clone()).or_default();
        Ok(())
    }

    async fn publish(
        &self,
        topic: &ContentTopic,
        payload: &[u8],
    ) -> Result<PublishReceipt, TransportError> {
        let max = self.max_payload_len(topic);
        if payload.len() > max {
            return Err(TransportError::TooLarge {
                size: payload.len(),
                max,
            });
        }
        let timestamp_ns = next_timestamp_ns();
        let wmsg = WakuMessage {
            payload: payload.to_vec(),
            content_topic: topic.as_str().to_owned(),
            version: Some(0),
            timestamp: Some(timestamp_ns),
            meta: None,
            proof: None,
            ephemeral: Some(false),
        };
        let encoded = wmsg.encode_to_vec();
        let transport_id =
            waku_message_hash(&self.pubsub, payload, topic.as_str(), &[], timestamp_ns);

        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::Publish {
                data: encoded,
                reply: tx,
            })
            .await
            .map_err(|_| TransportError::Unavailable("native transport task stopped".into()))?;
        tokio::time::timeout(self.cfg.request_timeout, rx)
            .await
            .map_err(|_| TransportError::Unavailable("publish timed out".into()))?
            .map_err(|_| {
                TransportError::Unavailable("native transport task dropped reply".into())
            })??;

        // Match LogosRestTransport / MockTransport self-delivery echo contract:
        // if this client is subscribed to `topic`, deliver the frame locally too.
        push_frame(
            &self.shared,
            &self.inbound_notify,
            &self.recovery_needed,
            &self.counters,
            self.cfg.max_topic_queue,
            InboundFrame {
                topic: topic.clone(),
                payload: payload.to_vec(),
                timestamp_ns,
                transport_id,
                source: FrameSource::Live,
            },
        );

        Ok(PublishReceipt {
            transport_id,
            timestamp_ns,
        })
    }

    async fn poll(&self, topic: &ContentTopic) -> Result<Vec<InboundFrame>, TransportError> {
        let mut g = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        let out: Vec<InboundFrame> = match g.queues.get_mut(topic) {
            Some(q) => q.drain(..).collect(),
            None => Vec::new(),
        };
        let drained_bytes: usize = out.iter().map(|f| f.payload.len()).sum();
        if let Some(tb) = g.topic_bytes.get_mut(topic) {
            *tb = tb.saturating_sub(drained_bytes);
        }
        g.total_bytes = g.total_bytes.saturating_sub(drained_bytes);
        Ok(out)
    }

    async fn history(&self, query: &HistoryQuery) -> Result<HistoryPage, TransportError> {
        if query.start_ns > query.end_ns {
            return Err(TransportError::Protocol(
                "history query start_ns > end_ns".into(),
            ));
        }
        if query.end_ns.saturating_sub(query.start_ns) > MAX_HISTORY_WINDOW_NS {
            return Err(TransportError::Protocol(
                "history query window exceeds 24 hours".into(),
            ));
        }
        let cursor_bytes = match &query.cursor {
            Some(c) => {
                let h = parse_hash(c)
                    .ok_or_else(|| TransportError::Protocol("invalid history cursor".into()))?;
                Some(h.to_vec())
            }
            None => None,
        };
        let limit = u64::from(query.limit.clamp(1, self.cfg.history_page_size));
        let req_id = format!("an-{}", self.req_seq.fetch_add(1, Ordering::Relaxed));
        let request = StoreQueryRequest {
            request_id: req_id.clone(),
            include_data: true,
            pubsub_topic: Some(self.pubsub.clone()),
            content_topics: vec![query.topic.as_str().to_owned()],
            time_start: Some(query.start_ns),
            time_end: Some(query.end_ns),
            message_hashes: Vec::new(),
            pagination_cursor: cursor_bytes,
            pagination_forward: true,
            pagination_limit: Some(limit),
        };

        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Cmd::StoreQuery {
                peer: None,
                request: Box::new(request),
                reply: tx,
            })
            .await
            .map_err(|_| {
                TransportError::HistoryUnavailable("native transport task stopped".into())
            })?;
        let resp = tokio::time::timeout(self.cfg.request_timeout, rx)
            .await
            .map_err(|_| TransportError::HistoryUnavailable("store query timed out".into()))?
            .map_err(|_| {
                TransportError::HistoryUnavailable("native transport task dropped reply".into())
            })??;

        let code = resp.status_code.unwrap_or(500);
        if code == 429 {
            return Err(TransportError::RateLimited(format!(
                "store returned status 429: {}",
                resp.status_desc.unwrap_or_default()
            )));
        }
        if code != 200 {
            return Err(TransportError::HistoryUnavailable(format!(
                "store returned status {code}: {}",
                resp.status_desc.unwrap_or_default()
            )));
        }
        if !resp.request_id.is_empty() && resp.request_id != req_id {
            return Err(TransportError::Protocol(format!(
                "store response request_id mismatch (expected {req_id:?}, got {:?})",
                resp.request_id
            )));
        }
        if resp.messages.len() > limit as usize {
            return Err(TransportError::Protocol(format!(
                "store returned {} messages exceeding requested limit {limit}",
                resp.messages.len()
            )));
        }

        let next_cursor = match resp.pagination_cursor {
            None => None,
            Some(ref c) if c.is_empty() => None,
            Some(c) if c.len() == 32 => Some(hex(&c)),
            Some(c) => {
                return Err(TransportError::Protocol(format!(
                    "malformed store pagination cursor length {}",
                    c.len()
                )));
            }
        };

        let raw_count = resp.messages.len();
        let mut frames = Vec::with_capacity(raw_count);
        for kv in resp.messages {
            if let Some(ref ps) = kv.pubsub_topic {
                if ps != &self.pubsub {
                    self.counters
                        .malformed_skipped
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
            let Some(wmsg) = kv.message else {
                self.counters
                    .malformed_skipped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if wmsg.encoded_len() > self.cfg.max_message_bytes
                || wmsg.meta.as_deref().map_or(0, <[u8]>::len) > MAX_WAKU_META_BYTES
            {
                self.counters
                    .malformed_skipped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let Ok(topic) = ContentTopic::new(wmsg.content_topic.clone()) else {
                self.counters
                    .malformed_skipped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            };
            if topic != query.topic {
                self.counters
                    .malformed_skipped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let ts = wmsg.timestamp.unwrap_or(0);
            if ts < query.start_ns || ts > query.end_ns {
                self.counters
                    .malformed_skipped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let recomputed = waku_message_hash(
                &self.pubsub,
                &wmsg.payload,
                topic.as_str(),
                wmsg.meta.as_deref().unwrap_or(&[]),
                ts,
            );
            if kv.message_hash.as_slice() != recomputed.as_slice() {
                self.counters
                    .hash_mismatches
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            frames.push(InboundFrame {
                topic,
                payload: wmsg.payload,
                timestamp_ns: ts,
                transport_id: recomputed,
                source: FrameSource::History,
            });
        }

        let filtered_count = raw_count.saturating_sub(frames.len());
        Ok(HistoryPage {
            frames,
            next_cursor,
            filtered_count,
        })
    }

    async fn status(&self) -> TransportStatus {
        let (tx, rx) = oneshot::channel();
        if self.cmd_tx.send(Cmd::Status { reply: tx }).await.is_err() {
            return TransportStatus {
                ready: false,
                detail: "native transport task stopped".into(),
                ..Default::default()
            };
        }
        tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_else(|| TransportStatus {
                ready: false,
                detail: "native transport status timed out".into(),
                ..Default::default()
            })
    }

    fn max_payload_len(&self, topic: &ContentTopic) -> usize {
        max_payload_for(self.cfg.max_message_bytes, topic.as_str().len())
    }

    fn max_history_window_ns(&self) -> i64 {
        MAX_HISTORY_WINDOW_NS
    }

    async fn wait_inbound(&self) -> bool {
        self.inbound_notify.notified().await;
        true
    }

    fn take_recovery_needed(&self) -> bool {
        self.recovery_needed.swap(false, Ordering::SeqCst)
    }
}

#[cfg(test)]
mod queue_tests {
    use super::*;

    /// Verifies that when a flooded discovery topic exceeds the shared 16 MiB
    /// client queue budget (`MAX_TOTAL_QUEUE_BYTES`), `push_frame` evicts from
    /// the largest/flooding topic rather than wiping quiet inbox queues.
    #[test]
    fn push_frame_evicts_largest_topic_and_preserves_quiet_inbox() {
        let shared = StdMutex::new(SharedQueues::default());
        let notify = Notify::new();
        let recovery = AtomicBool::new(false);
        let counters = Counters::default();

        let inbox = ContentTopic::new("/elipsis/1/inbox-07/proto").unwrap();
        let disc = ContentTopic::new("/elipsis/1/discover-spam/proto").unwrap();
        {
            let mut g = shared.lock().unwrap();
            g.subscribed.insert(inbox.clone());
            g.subscribed.insert(disc.clone());
        }

        // Enqueue 5 legitimate inbox frames.
        for i in 0..5u8 {
            push_frame(
                &shared,
                &notify,
                &recovery,
                &counters,
                1024,
                InboundFrame {
                    topic: inbox.clone(),
                    payload: vec![i; 2048],
                    timestamp_ns: i64::from(i),
                    transport_id: [i; 32],
                    source: FrameSource::Live,
                },
            );
        }

        // Flood discovery topic with 140 x 140 KiB = 19.6 MiB (> 16 MiB cap).
        for i in 0..140u32 {
            let mut tid = [0u8; 32];
            tid[..4].copy_from_slice(&i.to_be_bytes());
            push_frame(
                &shared,
                &notify,
                &recovery,
                &counters,
                1024,
                InboundFrame {
                    topic: disc.clone(),
                    payload: vec![0x42; 140 * 1024],
                    timestamp_ns: 1000 + i64::from(i),
                    transport_id: tid,
                    source: FrameSource::Live,
                },
            );
        }

        let g = shared.lock().unwrap();
        assert!(g.total_bytes <= MAX_TOTAL_QUEUE_BYTES);
        assert!(counters.queue_dropped.load(Ordering::Relaxed) > 0);
        assert_eq!(
            g.queues.get(&inbox).map(VecDeque::len).unwrap_or(0),
            5,
            "discovery flood must not evict quiet inbox frames"
        );
    }

    /// Regression test (Astra Med #4): when the destination topic is already at
    /// `max_queue` and its oldest frame is at least as large as the incoming
    /// frame, replacing it must drop ONLY that 1 frame and must NOT evict a
    /// frame from another quiet topic.
    #[test]
    fn push_frame_replaces_full_topic_before_global_eviction() {
        let shared = StdMutex::new(SharedQueues::default());
        let notify = Notify::new();
        let recovery = AtomicBool::new(false);
        let counters = Counters::default();

        let topic_a = ContentTopic::new("/elipsis/1/discover-a/proto").unwrap();
        let topic_b = ContentTopic::new("/elipsis/1/inbox-09/proto").unwrap();
        {
            let mut g = shared.lock().unwrap();
            g.subscribed.insert(topic_a.clone());
            g.subscribed.insert(topic_b.clone());
        }

        // Fill topic_b with half the budget (8 MiB) and topic_a with the other half
        // across `max_queue = 2` frames (2 x 4 MiB = 8 MiB -> total = 16 MiB exact).
        let half = MAX_TOTAL_QUEUE_BYTES / 2;
        let quarter = half / 2;
        push_frame(
            &shared,
            &notify,
            &recovery,
            &counters,
            2,
            InboundFrame {
                topic: topic_b.clone(),
                payload: vec![1; half],
                timestamp_ns: 1,
                transport_id: [1; 32],
                source: FrameSource::Live,
            },
        );
        for i in 0..2u8 {
            push_frame(
                &shared,
                &notify,
                &recovery,
                &counters,
                2,
                InboundFrame {
                    topic: topic_a.clone(),
                    payload: vec![2 + i; quarter],
                    timestamp_ns: 2 + i64::from(i),
                    transport_id: [2 + i; 32],
                    source: FrameSource::Live,
                },
            );
        }
        assert_eq!(counters.queue_dropped.load(Ordering::Relaxed), 0);

        // Push a 3rd quarter-sized frame into full `topic_a` (max_queue = 2).
        // Per-topic replacement frees `quarter` bytes first, so `topic_b` must
        // NOT be touched and total dropped must be exactly 1 (not 2).
        push_frame(
            &shared,
            &notify,
            &recovery,
            &counters,
            2,
            InboundFrame {
                topic: topic_a.clone(),
                payload: vec![9; quarter],
                timestamp_ns: 9,
                transport_id: [9; 32],
                source: FrameSource::Live,
            },
        );
        let g = shared.lock().unwrap();
        assert_eq!(g.total_bytes, MAX_TOTAL_QUEUE_BYTES);
        assert_eq!(counters.queue_dropped.load(Ordering::Relaxed), 1);
        assert_eq!(g.queues.get(&topic_a).map(VecDeque::len), Some(2));
        assert_eq!(g.queues.get(&topic_b).map(VecDeque::len), Some(1));
    }
}
