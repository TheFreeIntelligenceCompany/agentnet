//! Standalone pure-Rust Waku v2 Relay + Store v3 server (`NativeWakuRelay`).
//!
//! Runs with zero Docker: listens on TCP or WebSocket (`Noise` + `Yamux`),
//! validates and relays GossipSub frames on `/vac/waku/relay/2.0.0`, enforces
//! `/vac/waku/metadata/1.0.0`, archives non-ephemeral messages on a dedicated
//! SQLite worker thread (or RAM for `--memory-only`), and serves
//! `/vac/waku/store-query/3.0.0`.

use std::collections::HashSet;
use std::time::Duration;

use futures::StreamExt;
use libp2p::core::transport::ListenerId;
use libp2p::gossipsub::{self, MessageAcceptance};
use libp2p::ping;
use libp2p::request_response::{self, ResponseChannel};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId};
use prost::Message;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::behaviour::{build_behaviour, build_swarm, WakuBehaviourEvent};
use super::config::{keypair_from_hex_or_random, NativeRelayConfig};
use super::proto::{
    StoreQueryRequest, StoreQueryResponse, WakuMessage, WakuMetadataMessage, MAX_WAKU_META_BYTES,
};
use super::store_db::{StoreDb, StoreDbLimits};
use crate::waku_common::{next_timestamp_ns, waku_message_hash};
use crate::TransportError;

enum DbOp {
    Insert {
        pubsub: String,
        hash: [u8; 32],
        msg: WakuMessage,
        raw: Vec<u8>,
        now_ns: i64,
    },
    Prune {
        now_ns: i64,
    },
    Query {
        req: StoreQueryRequest,
        channel: ResponseChannel<StoreQueryResponse>,
    },
}

struct CancelOnDrop {
    cancel: CancellationToken,
    armed: bool,
}

impl CancelOnDrop {
    fn new(cancel: CancellationToken) -> Self {
        Self {
            cancel,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.cancel();
        }
    }
}

/// A running pure-Rust Waku v2 Relay + Store v3 server.
pub struct NativeWakuRelay {
    peer_id: PeerId,
    listen_addrs: Vec<Multiaddr>,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl NativeWakuRelay {
    /// Starts the relay + Store v3 server and waits until all configured
    /// listeners are bound (so ephemeral `/tcp/0` ports are immediately known).
    pub async fn start(cfg: NativeRelayConfig) -> Result<Self, TransportError> {
        let (listen_addrs_cfg, allowed_peers) = cfg.validate()?;
        let keypair = keypair_from_hex_or_random(cfg.node_key_hex.as_deref())?;
        let peer_id = PeerId::from(keypair.public());
        let pubsub_topic_str = cfg.pubsub_topic();

        let limits = StoreDbLimits {
            retention_seconds: cfg.retention_seconds,
            retention_capacity: cfg.retention_capacity,
            max_clock_skew_seconds: cfg.max_clock_skew_seconds,
        };
        let store_db = match &cfg.store_db_path {
            Some(path) => StoreDb::open_file(path, &pubsub_topic_str, limits)?,
            None => StoreDb::open_in_memory(&pubsub_topic_str, limits)?,
        };
        // Prune expired records before announcing readiness so restarted relays
        // never serve stale data during the first retention interval.
        let _ = store_db.prune(next_timestamp_ns());

        let gate = if allowed_peers.is_empty() {
            None
        } else {
            Some(allowed_peers.as_slice())
        };
        let behaviour = build_behaviour(
            &keypair,
            gate,
            cfg.max_message_bytes,
            Duration::from_secs(10),
            true,
        )?;
        let wants_ws = listen_addrs_cfg.iter().any(|a| {
            a.iter()
                .any(|p| matches!(p, libp2p::multiaddr::Protocol::Ws(_)))
        });
        let mut swarm = build_swarm(keypair, behaviour, wants_ws).await?;

        let gs_topic = gossipsub::IdentTopic::new(pubsub_topic_str.clone());
        swarm
            .behaviour_mut()
            .gossipsub
            .subscribe(&gs_topic)
            .map_err(|e| TransportError::Protocol(format!("relay subscribe failed: {e}")))?;

        let mut pending_listeners: HashSet<ListenerId> = HashSet::new();
        for addr in listen_addrs_cfg {
            let lid = swarm
                .listen_on(addr.clone())
                .map_err(|e| TransportError::Unavailable(format!("listen on {addr}: {e}")))?;
            pending_listeners.insert(lid);
        }

        // Single-owner SQLite worker thread: keeps blocking DB work off the
        // libp2p swarm loop while preserving FIFO write->query ordering.
        let (db_tx, mut db_rx) = mpsc::channel::<DbOp>(4096);
        let (store_reply_tx, mut store_reply_rx) =
            mpsc::channel::<(ResponseChannel<StoreQueryResponse>, StoreQueryResponse)>(256);
        let db_worker = tokio::task::spawn_blocking(move || {
            while let Some(op) = db_rx.blocking_recv() {
                match op {
                    DbOp::Insert {
                        pubsub,
                        hash,
                        msg,
                        raw,
                        now_ns,
                    } => {
                        if let Err(e) = store_db.insert(&pubsub, &hash, &msg, &raw, now_ns) {
                            tracing::warn!(error = %e, "failed to archive Waku message");
                        }
                    }
                    DbOp::Prune { now_ns } => {
                        if let Err(e) = store_db.prune(now_ns) {
                            tracing::warn!(error = %e, "relay store prune failed");
                        }
                    }
                    DbOp::Query { req, channel } => {
                        let resp = store_db.query(&req);
                        let _ = store_reply_tx.blocking_send((channel, resp));
                    }
                }
            }
        });

        let cancel = CancellationToken::new();
        let mut startup_guard = CancelOnDrop::new(cancel.clone());
        let loop_cancel = cancel.clone();
        let (ready_tx, ready_rx) = oneshot::channel::<Result<Vec<Multiaddr>, TransportError>>();
        let cluster_id = cfg.cluster_id;
        let shard = cfg.shard;
        let max_msg_bytes = cfg.max_message_bytes;

        let task = tokio::spawn(async move {
            let mut bound: Vec<Multiaddr> = Vec::new();
            let mut ready_tx = Some(ready_tx);
            let mut verified_peers: HashSet<PeerId> = HashSet::new();
            let mut prune_tick = tokio::time::interval(Duration::from_secs(300));
            prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            prune_tick.tick().await; // skip immediate first tick (already pruned at startup)

            loop {
                tokio::select! {
                    _ = loop_cancel.cancelled() => {
                        tracing::info!(%peer_id, "native Waku relay shutting down");
                        break;
                    }
                    _ = prune_tick.tick() => {
                        let _ = db_tx.try_send(DbOp::Prune { now_ns: next_timestamp_ns() });
                    }
                    Some((channel, resp)) = store_reply_rx.recv() => {
                        let _ = swarm.behaviour_mut().store.send_response(channel, resp);
                    }
                    event = swarm.select_next_some() => {
                        match event {
                            SwarmEvent::NewListenAddr { listener_id, address } => {
                                tracing::info!(%peer_id, %address, "native Waku relay listening");
                                bound.push(address);
                                pending_listeners.remove(&listener_id);
                                if pending_listeners.is_empty() {
                                    if let Some(tx) = ready_tx.take() {
                                        let _ = tx.send(Ok(bound.clone()));
                                    }
                                }
                            }
                            SwarmEvent::ListenerClosed { listener_id, reason, .. } => {
                                tracing::warn!(?listener_id, ?reason, "relay listener closed");
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(Err(TransportError::Unavailable(
                                        format!("relay listener closed: {reason:?}")
                                    )));
                                    break;
                                }
                            }
                            SwarmEvent::ListenerError { listener_id, error } => {
                                tracing::warn!(?listener_id, error = %error, "relay listener error");
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(Err(TransportError::Unavailable(
                                        format!("relay listener error: {error}")
                                    )));
                                    break;
                                }
                            }
                            SwarmEvent::ConnectionEstablished { peer_id: remote, .. } => {
                                tracing::debug!(%remote, "relay accepted connection");
                                swarm.behaviour_mut().metadata.send_request(
                                    &remote,
                                    WakuMetadataMessage::single(cluster_id, shard),
                                );
                            }
                            SwarmEvent::ConnectionClosed { peer_id: remote, num_established, .. } => {
                                if num_established == 0 {
                                    verified_peers.remove(&remote);
                                }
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
                                        "closing stale relay connection after ping failure"
                                    );
                                    let _ = swarm.close_connection(connection);
                                }
                            },
                            SwarmEvent::Behaviour(WakuBehaviourEvent::Metadata(ev)) => match ev {
                                request_response::Event::Message { peer, message, .. } => {
                                    match message {
                                        request_response::Message::Request { request, channel, .. } => {
                                            let ok = request.supports(cluster_id, shard);
                                            let _ = swarm.behaviour_mut().metadata.send_response(
                                                channel,
                                                WakuMetadataMessage::single(cluster_id, shard),
                                            );
                                            if ok {
                                                verified_peers.insert(peer);
                                            } else {
                                                tracing::warn!(
                                                    %peer,
                                                    remote_cluster = ?request.cluster_id,
                                                    "disconnecting peer with mismatched Waku cluster/shard"
                                                );
                                                verified_peers.remove(&peer);
                                                let _ = swarm.disconnect_peer_id(peer);
                                            }
                                        }
                                        request_response::Message::Response { response, .. } => {
                                            if response.supports(cluster_id, shard) {
                                                verified_peers.insert(peer);
                                            } else {
                                                tracing::warn!(
                                                    %peer,
                                                    remote_cluster = ?response.cluster_id,
                                                    "disconnecting peer with mismatched Waku cluster/shard"
                                                );
                                                verified_peers.remove(&peer);
                                                let _ = swarm.disconnect_peer_id(peer);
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
                                    let _ = swarm.disconnect_peer_id(peer);
                                }
                                _ => {}
                            },
                            SwarmEvent::Behaviour(WakuBehaviourEvent::Gossipsub(
                                gossipsub::Event::Message {
                                    propagation_source,
                                    message_id,
                                    message,
                                }
                            )) => {
                                let validated = if message.topic.as_str() != pubsub_topic_str
                                    || message.data.len() > max_msg_bytes
                                {
                                    None
                                } else {
                                    WakuMessage::decode(message.data.as_slice())
                                        .ok()
                                        .filter(|w| {
                                            !w.content_topic.is_empty()
                                                && w.meta.as_deref().map_or(0, <[u8]>::len)
                                                    <= MAX_WAKU_META_BYTES
                                        })
                                };
                                let acceptance = if validated.is_some() {
                                    MessageAcceptance::Accept
                                } else {
                                    MessageAcceptance::Reject
                                };
                                let _ = swarm
                                    .behaviour_mut()
                                    .gossipsub
                                    .report_message_validation_result(
                                        &message_id,
                                        &propagation_source,
                                        acceptance,
                                    );
                                if let Some(wmsg) = validated {
                                    let ts = wmsg.timestamp.unwrap_or(0);
                                    let hash = waku_message_hash(
                                        &pubsub_topic_str,
                                        &wmsg.payload,
                                        &wmsg.content_topic,
                                        wmsg.meta.as_deref().unwrap_or(&[]),
                                        ts,
                                    );
                                    let now_ns = next_timestamp_ns();
                                    if db_tx
                                        .try_send(DbOp::Insert {
                                            pubsub: pubsub_topic_str.clone(),
                                            hash,
                                            msg: wmsg,
                                            raw: message.data,
                                            now_ns,
                                        })
                                        .is_err()
                                    {
                                        tracing::warn!("relay store archive queue full; dropping archive write");
                                    }
                                }
                            }
                            SwarmEvent::Behaviour(WakuBehaviourEvent::Store(
                                request_response::Event::Message {
                                    peer,
                                    message: request_response::Message::Request {
                                        request,
                                        channel,
                                        ..
                                    },
                                    ..
                                }
                            )) => {
                                if !verified_peers.contains(&peer) {
                                    let resp = StoreQueryResponse {
                                        request_id: request.request_id,
                                        status_code: Some(403),
                                        status_desc: Some("peer metadata not verified".into()),
                                        messages: Vec::new(),
                                        pagination_cursor: None,
                                    };
                                    let _ = swarm.behaviour_mut().store.send_response(channel, resp);
                                    continue;
                                }
                                if let Err(err) = db_tx.try_send(DbOp::Query {
                                    req: request,
                                    channel,
                                }) {
                                    tracing::warn!(%peer, "relay store query queue full");
                                    if let DbOp::Query { req, channel } = err.into_inner() {
                                        let resp = StoreQueryResponse {
                                            request_id: req.request_id,
                                            status_code: Some(503),
                                            status_desc: Some("relay store busy".into()),
                                            messages: Vec::new(),
                                            pagination_cursor: None,
                                        };
                                        let _ =
                                            swarm.behaviour_mut().store.send_response(channel, resp);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            drop(db_tx);
            let _ = db_worker.await;
        });

        let listen_addrs = match tokio::time::timeout(Duration::from_secs(10), ready_rx).await {
            Ok(Ok(Ok(addrs))) => addrs,
            Ok(Ok(Err(e))) => {
                cancel.cancel();
                let _ = task.await;
                return Err(e);
            }
            Ok(Err(_)) => {
                cancel.cancel();
                let _ = task.await;
                return Err(TransportError::Unavailable(
                    "relay task exited during startup".into(),
                ));
            }
            Err(_) => {
                cancel.cancel();
                let _ = task.await;
                return Err(TransportError::Unavailable(
                    "timed out binding relay listener".into(),
                ));
            }
        };

        startup_guard.disarm();
        Ok(Self {
            peer_id,
            listen_addrs,
            cancel,
            task: Some(task),
        })
    }

    /// The relay's libp2p [`PeerId`].
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Bound listen multiaddrs without the `/p2p/<peer_id>` suffix.
    pub fn listen_addrs(&self) -> &[Multiaddr] {
        &self.listen_addrs
    }

    /// Full dialable multiaddrs including `/p2p/<peer_id>` (ready for
    /// `agentnet init --native --peer <MULTIADDR>`).
    pub fn multiaddrs(&self) -> Vec<String> {
        self.listen_addrs
            .iter()
            .map(|a| format!("{a}/p2p/{}", self.peer_id))
            .collect()
    }

    /// Shuts down the relay cleanly.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

impl Drop for NativeWakuRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
