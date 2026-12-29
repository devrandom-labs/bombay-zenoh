//
// Copyright (c) 2023 ZettaScale Technology
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Apache License, Version 2.0
// which is available at https://www.apache.org/licenses/LICENSE-2.0.
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//
// Contributors:
//   ZettaScale Zenoh Team, <zenoh@zettascale.tech>
//

//! CA-free TLS 1.3 configuration supplied programmatically by the session owner.

use alloc::sync::Arc;
#[cfg(feature = "tls")]
use core::fmt;

#[cfg(feature = "tls")]
use rustls::{pki_types::CertificateDer, ClientConfig, ServerConfig};
use serde::Serialize;
use zenoh_protocol::core::EndPoint;
#[cfg(feature = "tls")]
use zenoh_result::ZResult;

/// What the remote peer of a link proved it may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum VerifiedLinkScope {
    /// Peer presented a valid intra-cluster member capability / admission proof (speaks only for its own `node_aid`).
    ClusterMember,
    /// Peer presented a valid intra-cluster router capability / admission proof (authorized to relay cluster routes).
    ClusterRouter,
    /// Point-to-point cross-domain federated link (`app.dial` -> `.expose_federated()`).
    FederatedPointToPoint,
}

/// The KERI identity a remote peer proved during the TLS 1.3 handshake.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct VerifiedLinkIdentity {
    pub node_aid: Arc<str>,
    pub runtime_id: Arc<str>,
    pub link_scope: VerifiedLinkScope,
}

/// Which side of the handshake the certificates under extraction came from.
#[derive(Clone, Copy, Debug)]
pub enum VerifiedPeerDirection<'a> {
    /// The peer dialed this node's listener.
    InboundClient,
    /// This node dialed the peer at the given endpoint.
    OutboundServer(&'a EndPoint),
}

/// Supplies the server configuration for each accepted TCP connection.
#[cfg(feature = "tls")]
pub type ServerConfigSource = Arc<dyn Fn() -> Arc<ServerConfig> + Send + Sync>;

/// Supplies the client configuration for each dialed endpoint.
#[cfg(feature = "tls")]
pub type ClientConfigSource = Arc<dyn Fn(&EndPoint) -> ZResult<Arc<ClientConfig>> + Send + Sync>;

/// Derives the peer identity from the certificates of a completed handshake.
#[cfg(feature = "tls")]
pub type PeerIdentityExtractor = Arc<
    dyn Fn(&[CertificateDer<'_>], VerifiedPeerDirection<'_>) -> ZResult<VerifiedLinkIdentity>
        + Send
        + Sync,
>;

/// The complete TLS 1.3 policy of one session.
///
/// Each session owns its value, so sessions with different identities and
/// verifiers can share a process.
#[cfg(feature = "tls")]
#[derive(Clone)]
pub struct ProgrammaticTlsConfig {
    /// Called once per accepted TCP connection, so a rotated certificate applies to the
    /// next connection without restarting the listener. `None` refuses to listen.
    pub server_config: Option<ServerConfigSource>,
    /// Called once per dialed endpoint, so each endpoint can pin its own expected peer.
    pub client_config: ClientConfigSource,
    /// Called once per completed handshake. An error closes the connection before
    /// any Zenoh byte is exchanged.
    pub extract_peer_identity: PeerIdentityExtractor,
}

#[cfg(feature = "tls")]
impl fmt::Debug for ProgrammaticTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProgrammaticTlsConfig")
            .field("listens", &self.server_config.is_some())
            .finish_non_exhaustive()
    }
}

pub mod config {
    pub const TLS_CLOSE_LINK_ON_EXPIRATION: &str = "close_link_on_expiration";
    pub const TLS_CLOSE_LINK_ON_EXPIRATION_DEFAULT: bool = false;

    /// The time duration in milliseconds to wait for the TLS handshake to complete.
    pub const TLS_HANDSHAKE_TIMEOUT_MS: &str = "tls_handshake_timeout_ms";
    pub const TLS_HANDSHAKE_TIMEOUT_MS_DEFAULT: u64 = 10_000;
}

pub mod expiration {
    use std::{
        net::SocketAddr,
        sync::{atomic::AtomicBool, Weak},
    };

    use async_trait::async_trait;
    use time::OffsetDateTime;
    use tokio::{sync::Mutex as AsyncMutex, task::JoinHandle};
    use tokio_util::sync::CancellationToken;
    use zenoh_result::ZResult;

    #[async_trait]
    pub trait LinkWithCertExpiration: Send + Sync {
        async fn expire(&self) -> ZResult<()>;
    }

    #[derive(Debug)]
    pub struct LinkCertExpirationManager {
        token: CancellationToken,
        handle: AsyncMutex<Option<JoinHandle<ZResult<()>>>>,
        /// Closing the link is a critical section that requires exclusive access to expiration_task
        /// or the transport. `link_closing` is used to synchronize the access to this operation.
        link_closing: AtomicBool,
    }

    impl LinkCertExpirationManager {
        pub fn new(
            link: Weak<dyn LinkWithCertExpiration>,
            src_addr: SocketAddr,
            dst_addr: SocketAddr,
            link_type: &'static str,
            expiration_time: OffsetDateTime,
        ) -> Self {
            let token = CancellationToken::new();
            let handle = zenoh_runtime::ZRuntime::Acceptor.spawn(expiration_task(
                link,
                src_addr,
                dst_addr,
                link_type,
                expiration_time,
                token.clone(),
            ));
            Self {
                token,
                handle: AsyncMutex::new(Some(handle)),
                link_closing: AtomicBool::new(false),
            }
        }

        /// Takes exclusive access to closing the link.
        ///
        /// Returns `true` if successful, `false` if another task is (or finished) closing the link.
        pub fn set_closing(&self) -> bool {
            !self
                .link_closing
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        }

        /// Sends cancelation signal to expiration_task
        pub fn cancel_expiration_task(&self) {
            self.token.cancel()
        }

        /// Waits for expiration task to complete, returning its return value.
        pub async fn wait_for_expiration_task(&self) -> ZResult<()> {
            let mut lock = self.handle.lock().await;
            let handle = lock.take().expect("handle should be set");
            handle.await?
        }
    }

    async fn expiration_task(
        link: Weak<dyn LinkWithCertExpiration>,
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        link_type: &'static str,
        expiration_time: OffsetDateTime,
        token: CancellationToken,
    ) -> ZResult<()> {
        tracing::trace!(
            "Expiration task started for {} link {:?} => {:?}",
            link_type.to_uppercase(),
            src_addr,
            dst_addr,
        );
        tokio::select! {
            _ = token.cancelled() => {},
            _ = sleep_until_date(expiration_time) => {
                // expire the link
                if let Some(link) = link.upgrade() {
                    tracing::warn!(
                        "Closing {} link {:?} => {:?} : remote certificate chain expired",
                        link_type.to_uppercase(),
                        src_addr,
                        dst_addr,
                    );
                    return link.expire().await;
                }
            },
        }
        Ok(())
    }

    async fn sleep_until_date(wakeup_time: OffsetDateTime) {
        const MAX_SLEEP_DURATION: tokio::time::Duration = tokio::time::Duration::from_secs(600);
        loop {
            let now = OffsetDateTime::now_utc();
            if wakeup_time <= now {
                break;
            }
            // next sleep duration is the minimum between MAX_SLEEP_DURATION and the duration till wakeup
            // this mitigates the unsoundness of using `tokio::time::sleep` with long durations
            let wakeup_duration = std::time::Duration::try_from(wakeup_time - now)
                .expect("wakeup_time should be greater than now");
            let sleep_duration = tokio::time::Duration::min(MAX_SLEEP_DURATION, wakeup_duration);
            tokio::time::sleep(sleep_duration).await;
        }
    }
}
