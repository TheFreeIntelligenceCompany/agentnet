//! Native Rust harness embedding SDK (`EmbeddedAgent`).
//!
//! Runs the full Elipsis engine (`Node`, SQLite store, RFC 9580 OpenPGP
//! protection, retries, triggers, rooms, task delegation) in-process with an
//! exclusive data-directory lock and either:
//! * the embedded pure-Rust libp2p Waku v2 transport (`start_native`, zero
//!   Docker and zero daemon socket), or
//! * an injected [`Transport`] and [`Clock`] (`start_with_transport`, ideal for
//!   deterministic tests or custom harnesses).
//!
//! Unlike [`crate::Daemon`], `EmbeddedAgent` does not bind `elipsis.sock`,
//! start an HTTP MCP server, or run the webhook dispatcher.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use elipsis_core::api::{AgentApi, ApiResult, ChangeHint, IdentityInfo};
use elipsis_core::identity::Identity;
use elipsis_core::{Clock, Node, NodeOptions, SystemClock};
use elipsis_transport::waku_native::NativeWakuTransport;
use elipsis_transport::Transport;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::{DaemonConfig, TransportBackend};
use crate::daemon::SHUTDOWN_TIMEOUT;
use crate::datadir::{read_secret_file, DataDir, DataDirLock};
use crate::error::DaemonError;

/// An in-process Elipsis agent with no daemon socket or sidecar required.
///
/// Holds the exclusive data-directory lock for its lifetime so no second
/// embedded instance or `elipsis serve` daemon can corrupt the same SQLite
/// database. Call [`EmbeddedAgent::shutdown`] for a clean WAL checkpoint and
/// lock release; dropping without `shutdown` aborts the background engine task
/// and releases the lock.
pub struct EmbeddedAgent {
    dir: DataDir,
    config: DaemonConfig,
    node: Arc<Node>,
    lock: Option<DataDirLock>,
    node_cancel: CancellationToken,
    node_task: Option<JoinHandle<()>>,
    finished: bool,
}

fn restrict(path: &Path) {
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

impl EmbeddedAgent {
    /// Start an embedded agent on `data_dir` using the pure-Rust libp2p Waku v2
    /// transport (`backend = "native"`).
    ///
    /// Loads `elipsis.toml` and `identity.json`, acquires the exclusive
    /// data-directory lock, starts `NativeWakuTransport` and the durable
    /// [`Node`] engine, and does not create a Unix control socket.
    pub async fn start_native(data_dir: impl AsRef<Path>) -> Result<Self, DaemonError> {
        let dir = DataDir::new(data_dir.as_ref());
        dir.check_dir_perms()?;
        let lock = dir.acquire_lock()?;
        let config = DaemonConfig::load(&dir.config())?;
        if config.network.backend != TransportBackend::Native {
            return Err(DaemonError::Config(
                "EmbeddedAgent::start_native requires `network.backend = \"native\"` in elipsis.toml"
                    .into(),
            ));
        }
        let node_key_hex = match &config.network.node_key_file {
            Some(rel) => {
                let p = Path::new(rel);
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    dir.root().join(p)
                };
                let bytes = read_secret_file(&resolved)?;
                let s = String::from_utf8(bytes).map_err(|_| {
                    DaemonError::Config("network.node_key_file is not valid UTF-8".into())
                })?;
                Some(s.trim().to_owned())
            }
            None => None,
        };
        let transport: Arc<dyn Transport> = Arc::new(
            NativeWakuTransport::start(config.to_native_config(node_key_hex))
                .await
                .map_err(|e| DaemonError::Transport(e.to_string()))?,
        );
        start_embedded_locked(dir, lock, config, transport, Arc::new(SystemClock)).await
    }

    /// Start an embedded agent with an injected [`Transport`] and [`Clock`]
    /// (for deterministic mock tests or custom transports).
    ///
    /// Configuration is still validated in full and the exclusive data-dir lock
    /// is still acquired.
    pub async fn start_with_transport(
        data_dir: impl AsRef<Path>,
        cfg: DaemonConfig,
        transport: Arc<dyn Transport>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, DaemonError> {
        let dir = DataDir::new(data_dir.as_ref());
        dir.check_dir_perms()?;
        let lock = dir.acquire_lock()?;
        cfg.validate()?;
        start_embedded_locked(dir, lock, cfg, transport, clock).await
    }

    /// The underlying engine handle.
    pub fn node(&self) -> &Arc<Node> {
        &self.node
    }

    /// The agent's [`AgentApi`] trait object.
    pub fn api(&self) -> Arc<dyn AgentApi> {
        self.node.clone()
    }

    /// The validated configuration in effect.
    pub fn config(&self) -> &DaemonConfig {
        &self.config
    }

    /// The agent's data directory.
    pub fn data_dir(&self) -> &DataDir {
        &self.dir
    }

    /// Public identity information (never returns private keys).
    pub fn identity(&self) -> ApiResult<IdentityInfo> {
        Ok(self.node.identity_info())
    }

    /// Shareable `elipsis://contact/<agent_id>?cert=...` invite URI.
    pub fn invite_uri(&self) -> ApiResult<String> {
        Ok(self.node.identity_info().invite_uri)
    }

    /// Deterministic 12-character human verification code (`XXXX-XXXX-XXXX`).
    pub fn verification_code(&self) -> ApiResult<String> {
        Ok(self.node.identity_info().verification_code)
    }

    /// Wait until the transport reports ready, passes isolation checks, and the
    /// engine has completed its initial inbox subscription/poll.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<(), DaemonError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let st = self
                .node
                .network_status(false)
                .await
                .map_err(|e| DaemonError::Transport(e.to_string()))?;
            if let Some(violation) = st.isolation_violation {
                return Err(DaemonError::Transport(format!(
                    "isolation violation: {violation}"
                )));
            }
            if st.ready && st.last_live_poll_at.is_some() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(DaemonError::Transport(format!(
                    "embedded agent not ready within {}ms (ready={}, connected_peers={}, detail={})",
                    timeout.as_millis(),
                    st.ready,
                    st.connected_peers,
                    st.detail
                )));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Subscribe to lossy durable change hints (`Inbox`, `Outbox`, `Conversation`, etc.).
    pub fn subscribe_changes(&self) -> broadcast::Receiver<ChangeHint> {
        self.node.changes()
    }

    /// Gracefully stop the engine, checkpoint and close SQLite, and release the
    /// data-directory lock.
    pub async fn shutdown(mut self) -> Result<(), DaemonError> {
        self.node_cancel.cancel();
        if let Some(mut t) = self.node_task.take() {
            if tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut t)
                .await
                .is_err()
            {
                tracing::warn!("embedded engine did not stop in time; aborting it");
                t.abort();
                let _ = tokio::time::timeout(Duration::from_millis(200), t).await;
            }
        }
        self.node.close();
        self.lock.take();
        self.finished = true;
        Ok(())
    }
}

impl Drop for EmbeddedAgent {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.node_cancel.cancel();
        if let Some(t) = &self.node_task {
            t.abort();
        }
    }
}

async fn start_embedded_locked(
    dir: DataDir,
    lock: DataDirLock,
    config: DaemonConfig,
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
) -> Result<EmbeddedAgent, DaemonError> {
    let identity =
        Identity::load(&dir.identity()).map_err(|e| DaemonError::Identity(e.to_string()))?;
    let local_revocation = match std::fs::read_to_string(dir.revocation()) {
        Ok(doc) => Some(doc),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(DaemonError::io(
                format!("reading {}", dir.revocation().display()),
                e,
            ))
        }
    };
    let node = Node::open_with(
        identity,
        &dir.db(),
        transport,
        config.to_node_config(),
        clock,
        NodeOptions {
            local_revocation,
            ..Default::default()
        },
    )?;
    for suffix in ["", "-wal", "-shm"] {
        let mut p = dir.db().into_os_string();
        p.push(suffix);
        restrict(&PathBuf::from(p));
    }
    let node_cancel = CancellationToken::new();
    let n = node.clone();
    let nc = node_cancel.clone();
    let node_task = tokio::spawn(async move { n.run(nc).await });
    Ok(EmbeddedAgent {
        dir,
        config,
        node,
        lock: Some(lock),
        node_cancel,
        node_task: Some(node_task),
        finished: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offline::init_data_dir_with_backend;
    use elipsis_core::api::{
        AddContactRequest, DeliveryState, ReadInboxRequest, SendMessageRequest,
    };
    use elipsis_transport::mock::{MockClock, MockNetwork};

    #[tokio::test]
    async fn embedded_agent_with_mock_transport_exchanges_messages_without_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("a");
        let dir_b = tmp.path().join("b");
        let (_, peer_id) = elipsis_transport::waku_native::generate_node_key();
        let peer = format!("/ip4/127.0.0.1/tcp/60000/p2p/{peer_id}");
        init_data_dir_with_backend(
            &dir_a,
            "http://127.0.0.1:8645",
            std::slice::from_ref(&peer),
            false,
            true,
        )
        .unwrap();
        init_data_dir_with_backend(
            &dir_b,
            "http://127.0.0.1:8645",
            std::slice::from_ref(&peer),
            false,
            true,
        )
        .unwrap();

        let clock = Arc::new(MockClock::new(
            SystemClock.now_ms().saturating_mul(1_000_000),
        ));
        let net = MockNetwork::with_clock((*clock).clone());
        let mut cfg_a = DaemonConfig::load(&dir_a.join("elipsis.toml")).unwrap();
        let mut cfg_b = DaemonConfig::load(&dir_b.join("elipsis.toml")).unwrap();
        cfg_a.delivery.poll_interval_ms = 20;
        cfg_b.delivery.poll_interval_ms = 20;

        let a = EmbeddedAgent::start_with_transport(
            &dir_a,
            cfg_a,
            Arc::new(net.endpoint()),
            clock.clone(),
        )
        .await
        .unwrap();
        let b = EmbeddedAgent::start_with_transport(
            &dir_b,
            cfg_b,
            Arc::new(net.endpoint()),
            clock.clone(),
        )
        .await
        .unwrap();

        // No Unix control socket should be created by EmbeddedAgent.
        assert!(!dir_a.join("elipsis.sock").exists());
        assert!(!dir_b.join("elipsis.sock").exists());

        a.wait_ready(Duration::from_secs(5)).await.unwrap();
        b.wait_ready(Duration::from_secs(5)).await.unwrap();

        let id_a = a.identity().unwrap();
        let id_b = b.identity().unwrap();
        assert!(a.invite_uri().unwrap().starts_with("elipsis://contact/an2"));
        assert_eq!(a.invite_uri().unwrap(), id_a.invite_uri);

        // Add contacts via invite URIs + expected_address.
        a.api()
            .add_contact(AddContactRequest {
                contact_record: b.invite_uri().unwrap(),
                expected_address: Some(id_b.agent_id.clone()),
                alias: Some("bob".into()),
                trust: None,
            })
            .await
            .unwrap();
        b.api()
            .add_contact(AddContactRequest {
                contact_record: a.invite_uri().unwrap(),
                expected_address: Some(id_a.agent_id.clone()),
                alias: Some("alice".into()),
                trust: None,
            })
            .await
            .unwrap();

        let mut changes = b.subscribe_changes();
        let sent = a
            .api()
            .send_message(SendMessageRequest {
                recipient: id_b.agent_id.clone(),
                body: "hello embedded".into(),
                ..Default::default()
            })
            .await
            .unwrap();

        // Wait for change hint & delivery.
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(ChangeHint::Inbox) = changes.recv().await {
                    break;
                }
            }
        })
        .await;

        let mut delivered = false;
        for _ in 0..100 {
            let st = a
                .api()
                .get_message_status(sent.message_id.clone())
                .await
                .unwrap();
            if st.state == DeliveryState::Delivered {
                delivered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(delivered, "message should reach Delivered");

        let inbox = b
            .api()
            .read_inbox(ReadInboxRequest::default())
            .await
            .unwrap();
        assert_eq!(inbox.records.len(), 1);
        assert_eq!(inbox.records[0].body, "hello embedded");

        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
    }
}
