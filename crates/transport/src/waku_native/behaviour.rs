//! Combined `libp2p` [`NetworkBehaviour`] and swarm builder for Waku v2.

use std::iter;
use std::time::Duration;

use libp2p::connection_limits::{self, ConnectionLimits};
use libp2p::gossipsub;
use libp2p::identify;
use libp2p::identity::Keypair;
use libp2p::noise;
use libp2p::ping;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::NetworkBehaviour;
use libp2p::tcp;
use libp2p::yamux;
use libp2p::{PeerId, StreamProtocol, Swarm, SwarmBuilder};
use libp2p_allow_block_list::{AllowedPeers, Behaviour as AllowBlockBehaviour};

use super::proto::{
    gossipsub_message_id, MetadataCodec, StoreCodec, METADATA_PROTOCOL, RELAY_PROTOCOL,
    STORE_PROTOCOL,
};
use crate::TransportError;

/// Preventive connection gate: `Toggle(Some(AllowedPeers))` when peer allowlist
/// is enforced (private mode, audited public mode, or relay with `--allow-peer`),
/// or `Toggle(None)` when open (plain public mode / open relay).
pub(crate) type GateBehaviour = Toggle<AllowBlockBehaviour<AllowedPeers>>;

/// Composed Waku v2 libp2p behaviour: preventive peer allowlist, connection
/// limits, Ping keepalive, Identify, Waku Relay (GossipSub on
/// `/vac/waku/relay/2.0.0`), Waku Metadata (`/vac/waku/metadata/1.0.0`), and
/// Waku Store v3 (`/vac/waku/store-query/3.0.0`).
#[derive(NetworkBehaviour)]
pub(crate) struct WakuBehaviour {
    pub gate: GateBehaviour,
    pub limits: connection_limits::Behaviour,
    pub ping: ping::Behaviour,
    pub identify: identify::Behaviour,
    pub gossipsub:
        gossipsub::Behaviour<gossipsub::IdentityTransform, gossipsub::WhitelistSubscriptionFilter>,
    pub metadata: request_response::Behaviour<MetadataCodec>,
    pub store: request_response::Behaviour<StoreCodec>,
}

pub(crate) fn build_behaviour(
    keypair: &Keypair,
    allowed_peers: Option<&[PeerId]>,
    pubsub_topic: &str,
    max_message_bytes: usize,
    request_timeout: Duration,
    is_relay: bool,
) -> Result<WakuBehaviour, TransportError> {
    let gate = match allowed_peers {
        Some(list) => {
            let mut b = AllowBlockBehaviour::<AllowedPeers>::default();
            for pid in list {
                b.allow_peer(*pid);
            }
            Toggle::from(Some(b))
        }
        None => Toggle::from(None),
    };

    let conn_limits = if is_relay {
        ConnectionLimits::default()
            .with_max_pending_incoming(Some(64))
            .with_max_pending_outgoing(Some(32))
            .with_max_established_per_peer(Some(4))
            .with_max_established(Some(256))
    } else {
        ConnectionLimits::default()
            .with_max_pending_incoming(Some(16))
            .with_max_pending_outgoing(Some(32))
            .with_max_established_per_peer(Some(4))
            .with_max_established(Some(64))
    };
    let limits = connection_limits::Behaviour::new(conn_limits);

    // Active Ping keepalive; ping failures are explicitly handled in the event
    // loops via `swarm.close_connection(connection)` (libp2p-ping 0.48 does not
    // auto-close connections on ping failure, and silently swallows the first
    // consecutive failure internally before emitting `Err`).
    let ping = ping::Behaviour::new(
        ping::Config::new()
            .with_interval(Duration::from_secs(10))
            .with_timeout(Duration::from_secs(5)),
    );

    let agent_version = if is_relay {
        concat!("agentnet-native-relay/", env!("CARGO_PKG_VERSION"))
    } else {
        concat!("agentnet-native-client/", env!("CARGO_PKG_VERSION"))
    };
    // Disable Identify's address cache (`with_cache_size(0)`) so self-reported
    // peer addresses cannot steer private clients toward public IPs.
    let identify = identify::Behaviour::new(
        identify::Config::new("/ipfs/id/1.0.0".into(), keypair.public())
            .with_agent_version(agent_version.into())
            .with_cache_size(0),
    );

    // GossipSub configured to Waku Relay 2.0.0 wire spec:
    // - exact protocol ID `/vac/waku/relay/2.0.0` (NOT `protocol_id_prefix`,
    //   which would append `/1.1.0`)
    // - Anonymous messages (no libp2p from/seqno/signature; matches nwaku)
    // - flood_publish(true) for immediate delivery on small private meshes
    // - message_id_fn = SHA-256(message.data) matching waku_relay/message_id.nim
    // - on relays, `validate_messages()` requires explicit acceptance before
    //   forwarding so oversize or malformed Waku frames are rejected, not forwarded.
    let max_transmit = max_message_bytes.saturating_add(64 * 1024).max(256 * 1024);
    let mut gs_builder = gossipsub::ConfigBuilder::default();
    gs_builder
        .protocol_id(RELAY_PROTOCOL, gossipsub::Version::V1_1)
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .message_id_fn(gossipsub_message_id)
        .flood_publish(true)
        .max_transmit_size(max_transmit)
        .heartbeat_interval(Duration::from_millis(500))
        .mesh_outbound_min(0);
    if is_relay {
        // Hub relays serve star-topology leaf agents that only peer with the
        // relay (not with each other). Keeping mesh_n/mesh_n_high aligned with
        // the 256-connection limit prevents GossipSub from pruning leaf agents
        // out of the eager forwarding mesh once >12 agents connect.
        gs_builder
            .mesh_n_low(1)
            .mesh_n(256)
            .mesh_n_high(256)
            .validate_messages();
    } else {
        gs_builder.mesh_n_low(1).mesh_n(4).mesh_n_high(12);
    }
    let gs_cfg = gs_builder
        .build()
        .map_err(|e| TransportError::Protocol(format!("gossipsub config: {e}")))?;

    let allowed_topic = gossipsub::IdentTopic::new(pubsub_topic);
    let sub_filter =
        gossipsub::WhitelistSubscriptionFilter(iter::once(allowed_topic.hash()).collect());
    let gossipsub = gossipsub::Behaviour::new_with_subscription_filter(
        gossipsub::MessageAuthenticity::Anonymous,
        gs_cfg,
        sub_filter,
    )
    .map_err(|e| TransportError::Protocol(format!("gossipsub init: {e}")))?;

    let metadata = request_response::Behaviour::new(
        iter::once((
            StreamProtocol::new(METADATA_PROTOCOL),
            ProtocolSupport::Full,
        )),
        request_response::Config::default()
            .with_request_timeout(request_timeout)
            .with_max_concurrent_streams(16),
    );

    let store_support = if is_relay {
        ProtocolSupport::Full
    } else {
        ProtocolSupport::Outbound
    };
    let store = request_response::Behaviour::new(
        iter::once((StreamProtocol::new(STORE_PROTOCOL), store_support)),
        request_response::Config::default()
            .with_request_timeout(request_timeout)
            .with_max_concurrent_streams(16),
    );

    Ok(WakuBehaviour {
        gate,
        limits,
        ping,
        identify,
        gossipsub,
        metadata,
        store,
    })
}

/// Builds a `libp2p::Swarm<WakuBehaviour>`.
///
/// When `enable_dns` is `false` (private mode), neither `libp2p-dns` nor
/// `libp2p-websocket` (which wraps DNS) is wired into the transport stack,
/// guaranteeing zero DNS egress by construction. When `enable_dns` is `true`
/// (public mode), TCP + DNS + WebSocket (`ws`/`wss`) are enabled.
pub(crate) async fn build_swarm(
    keypair: Keypair,
    behaviour: WakuBehaviour,
    enable_dns: bool,
) -> Result<Swarm<WakuBehaviour>, TransportError> {
    let tcp_cfg = tcp::Config::default().nodelay(true);
    let swarm = if enable_dns {
        SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(tcp_cfg, noise::Config::new, yamux::Config::default)
            .map_err(|e| TransportError::Protocol(format!("libp2p tcp init: {e}")))?
            .with_dns()
            .map_err(|e| TransportError::Protocol(format!("libp2p dns init: {e}")))?
            .with_websocket(noise::Config::new, yamux::Config::default)
            .await
            .map_err(|e| TransportError::Protocol(format!("libp2p websocket init: {e}")))?
            .with_behaviour(|_| behaviour)
            .expect("infallible behaviour closure")
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build()
    } else {
        SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(tcp_cfg, noise::Config::new, yamux::Config::default)
            .map_err(|e| TransportError::Protocol(format!("libp2p tcp init: {e}")))?
            .with_behaviour(|_| behaviour)
            .expect("infallible behaviour closure")
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build()
    };
    Ok(swarm)
}
