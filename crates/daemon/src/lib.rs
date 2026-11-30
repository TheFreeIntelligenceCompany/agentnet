//! Elipsis daemon: the persistent service around the engine.
//!
//! * [`config`]: `elipsis.toml` (private by default, fail-closed validation).
//! * [`datadir`]: layout, permissions, exclusive lock, tokens.
//! * [`daemon`]: [`Daemon::start`] / [`Daemon::start_with_transport`], graceful shutdown.
//! * [`server`] + [`proto`]: the control and event socket (`elipsis.sock`).
//! * [`client`]: [`RemoteAgent`] (an `AgentApi` over the socket) and [`EventStream`].
//! * [`webhook`]: optional signed outbound webhook and [`webhook::verify_signature`].
//! * [`offline`]: init / identity export / import / rotation (daemon stopped).
//!
//! See `docs/host-integration.md` and `docs/configuration.md`.

#[cfg(not(unix))]
compile_error!("elipsis-daemon supports Unix only (Unix domain sockets, 0600/0700 permissions)");

pub mod client;
pub mod config;
pub mod daemon;
pub mod datadir;
pub mod embed;
pub mod error;
pub mod offline;
pub mod proto;
pub mod server;
pub mod webhook;

pub use client::{EventStream, RemoteAgent};
pub use config::{
    render_native_config, render_private_config, sample_native_config,
    sample_native_public_relay_config, sample_private_config, sample_public_config,
    sample_public_relay_config, DaemonConfig, Mode, TransportBackend,
};
pub use daemon::{Daemon, RunningDaemon, ShutdownHandle};
pub use datadir::DataDir;
pub use embed::EmbeddedAgent;
pub use error::DaemonError;
