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
#[cfg(all(feature = "uring", target_os = "linux"))]
use std::os::fd::RawFd;
use std::{convert::TryInto, fmt, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use time::OffsetDateTime;
use tokio::{
    io::{split, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    net::{TcpListener, TcpStream},
    sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, TryAcquireError},
    task::JoinSet,
    time::{sleep, timeout},
};
use tokio_rustls::{
    rustls::{CommonState, ProtocolVersion},
    server::TlsStream as ServerTlsStream,
    TlsAcceptor, TlsConnector, TlsStream,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::instrument::WithSubscriber;
use x509_parser::prelude::{FromDer, X509Certificate};
use zenoh_core::{bail, zasynclock};
use zenoh_link_commons::{
    get_ip_interface_names,
    tls::{
        expiration::{LinkCertExpirationManager, LinkWithCertExpiration},
        PeerIdentityExtractor, ProgrammaticTlsConfig, ServerConfigSource,
    },
    LinkAuthId, LinkManagerUnicastTrait, LinkUnicast, LinkUnicastTrait, ListenersUnicastIP,
    NewLinkChannelSender, VerifiedLinkIdentity, VerifiedPeerDirection, BIND_INTERFACE, BIND_SOCKET,
};
use zenoh_protocol::{
    core::{EndPoint, Locator, Priority},
    transport::BatchSize,
};
use zenoh_result::{zerror, ZResult};
use zenoh_runtime::ZRuntime;

use crate::{
    utils::{get_tls_addr, get_tls_host, get_tls_server_name, TlsEndpointOptions, TlsResources},
    TLS_ACCEPT_THROTTLE_TIME, TLS_DEFAULT_MTU, TLS_LINGER_TIMEOUT, TLS_LOCATOR_PREFIX,
};

#[cfg(test)]
mod tests;

/// The number of connections that a listener authenticates at once. The next ones wait in the
/// backlog of the socket, so that unauthenticated peers cannot exhaust this process.
const MAX_PENDING_HANDSHAKES: usize = 128;

#[derive(Default, Debug, PartialEq, Eq, Hash)]
pub struct TlsCommonName(String);

pub struct LinkUnicastTls {
    // Tokio's halves share one poll lock over the TLS stream. Directional
    // locks additionally preserve whole-operation ordering within each lane.
    reader: AsyncMutex<ReadHalf<TlsStream<TcpStream>>>,
    writer: AsyncMutex<WriteHalf<TlsStream<TcpStream>>>,
    // The source socket address of this link (address used on the local host)
    src_addr: SocketAddr,
    src_locator: Locator,
    // The destination socket address of this link (address used on the local host)
    dst_addr: SocketAddr,
    dst_locator: Locator,
    auth_identifier: LinkAuthId,
    mtu: BatchSize,
    expiration_manager: Option<LinkCertExpirationManager>,
    // Drop after the reader and writer release the original stream.
    _connection: Option<OwnedSemaphorePermit>,
}

impl LinkUnicastTls {
    fn new(
        socket: TlsStream<TcpStream>,
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        auth_identifier: LinkAuthId,
        expiration_manager: Option<LinkCertExpirationManager>,
        connection: Option<OwnedSemaphorePermit>,
    ) -> LinkUnicastTls {
        let (tcp_stream, _) = socket.get_ref();
        // Set the TLS nodelay option
        if let Err(err) = tcp_stream.set_nodelay(true) {
            tracing::warn!(
                "Unable to set NODEALY option on TLS link {} => {}: {}",
                src_addr,
                dst_addr,
                err
            );
        }

        // Set the TLS linger option
        #[allow(deprecated)]
        if let Err(err) = tcp_stream.set_linger(Some(Duration::from_secs(
            (*TLS_LINGER_TIMEOUT).try_into().unwrap(),
        ))) {
            tracing::warn!(
                "Unable to set LINGER option on TLS link {} => {}: {}",
                src_addr,
                dst_addr,
                err
            );
        }

        // Compute the MTU
        // See IETF RFC6691: https://datatracker.ietf.org/doc/rfc6691/
        let header = match src_addr.ip() {
            std::net::IpAddr::V4(_) => 40,
            std::net::IpAddr::V6(_) => 60,
        };
        #[allow(unused_mut)] // mut is not needed when target_family != unix
        let mut mtu = *TLS_DEFAULT_MTU - header;

        // target limitation of socket2: https://docs.rs/socket2/latest/src/socket2/sys/unix.rs.html#1544
        #[cfg(target_family = "unix")]
        {
            let socket = socket2::SockRef::from(&tcp_stream);
            // Get the MSS and divide it by 2 to ensure we can at least fill half the MSS
            let mss = socket.mss().unwrap_or(mtu as u32) / 2;
            // Compute largest multiple of TCP MSS that is smaller of default MTU
            let mut tgt = mss;
            while (tgt + mss) < mtu as u32 {
                tgt += mss;
            }
            mtu = (mtu as u32).min(tgt) as BatchSize;
        }

        let (reader, writer) = split(socket);
        // Build the Tls object
        LinkUnicastTls {
            reader: AsyncMutex::new(reader),
            writer: AsyncMutex::new(writer),
            src_addr,
            src_locator: Locator::new(TLS_LOCATOR_PREFIX, src_addr.to_string(), "").unwrap(),
            dst_addr,
            dst_locator: Locator::new(TLS_LOCATOR_PREFIX, dst_addr.to_string(), "").unwrap(),
            auth_identifier,
            mtu,
            expiration_manager,
            _connection: connection,
        }
    }

    async fn close(&self) -> ZResult<()> {
        tracing::trace!("Closing TLS link: {}", self);
        let mut writer = zasynclock!(self.writer);
        let res = writer.shutdown().await;
        tracing::trace!("TLS link shutdown {}: {:?}", self, res);
        res.map_err(|e| zerror!(e => "TLS link shutdown failed").into())
    }
}

#[async_trait]
impl LinkUnicastTrait for LinkUnicastTls {
    async fn close(&self) -> ZResult<()> {
        if let Some(expiration_manager) = &self.expiration_manager {
            if !expiration_manager.set_closing() {
                // expiration_task is closing link, return its returned ZResult to Transport
                return expiration_manager.wait_for_expiration_task().await;
            }
            // cancel the expiration task and close link
            expiration_manager.cancel_expiration_task();
            let res = self.close().await;
            drop(expiration_manager.wait_for_expiration_task().await);
            return res;
        }
        self.close().await
    }

    async fn write(&self, buffer: &[u8], _priority: Option<Priority>) -> ZResult<usize> {
        let mut writer = zasynclock!(self.writer);
        writer.write(buffer).await.map_err(|e| {
            tracing::trace!("Write error on TLS link {}: {}", self, e);
            zerror!(e => "TLS link write failed").into()
        })
    }

    async fn write_all(&self, buffer: &[u8], _priority: Option<Priority>) -> ZResult<()> {
        let mut writer = zasynclock!(self.writer);
        writer.write_all(buffer).await.map_err(|e| {
            tracing::trace!("Write error on TLS link {}: {}", self, e);
            zerror!(e => "TLS link write_all failed")
        })?;
        writer.flush().await.map_err(|e| {
            tracing::trace!("Flush error on TLS link {}: {}", self, e);
            zerror!(e => "TLS link flush failed").into()
        })
    }

    async fn read(&self, buffer: &mut [u8], _priority: Option<Priority>) -> ZResult<usize> {
        let mut reader = zasynclock!(self.reader);
        reader.read(buffer).await.map_err(|e| {
            tracing::trace!("Read error on TLS link {}: {}", self, e);
            zerror!(e => "TLS link read failed").into()
        })
    }

    async fn read_exact(&self, buffer: &mut [u8], _priority: Option<Priority>) -> ZResult<()> {
        let mut reader = zasynclock!(self.reader);
        let _ = reader.read_exact(buffer).await.map_err(|e| {
            tracing::trace!("Read error on TLS link {}: {}", self, e);
            zerror!(e => "TLS link read_exact failed")
        })?;
        Ok(())
    }

    #[inline(always)]
    fn get_src(&self) -> &Locator {
        &self.src_locator
    }

    #[inline(always)]
    fn get_dst(&self) -> &Locator {
        &self.dst_locator
    }

    #[inline(always)]
    fn get_mtu(&self) -> BatchSize {
        self.mtu
    }

    #[inline(always)]
    fn get_interface_names(&self) -> Vec<String> {
        get_ip_interface_names(&self.src_addr)
    }

    #[inline(always)]
    fn is_reliable(&self) -> bool {
        super::IS_RELIABLE
    }

    #[inline(always)]
    fn is_streamed(&self) -> bool {
        true
    }

    #[inline(always)]
    fn get_auth_id(&self) -> &LinkAuthId {
        &self.auth_identifier
    }

    #[cfg(all(feature = "uring", target_os = "linux"))]
    fn get_fd(&self) -> ZResult<RawFd> {
        bail!("Correct FD unavailable for TLS extension")
    }
}

#[async_trait]
impl LinkWithCertExpiration for LinkUnicastTls {
    async fn expire(&self) -> ZResult<()> {
        let expiration_manager = self
            .expiration_manager
            .as_ref()
            .expect("expiration_manager should be set");
        if expiration_manager.set_closing() {
            return self.close().await;
        }
        // Transport is already closing the link
        Ok(())
    }
}

impl fmt::Display for LinkUnicastTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} => {}", self.src_addr, self.dst_addr)?;
        Ok(())
    }
}

impl fmt::Debug for LinkUnicastTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls")
            .field("src", &self.src_addr)
            .field("dst", &self.dst_addr)
            .finish()
    }
}

pub struct LinkManagerUnicastTls {
    manager: NewLinkChannelSender,
    listeners: ListenersUnicastIP,
    blocking_tasks: TaskTracker,
    connections: Option<Arc<Semaphore>>,
    programmatic_tls: Option<ProgrammaticTlsConfig>,
}

impl fmt::Debug for LinkManagerUnicastTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkManagerUnicastTls")
            .field("manager", &self.manager)
            .field("listeners", &self.listeners)
            .field("programmatic_tls", &self.programmatic_tls)
            .finish()
    }
}

impl LinkManagerUnicastTls {
    pub fn new(manager: NewLinkChannelSender) -> Self {
        Self {
            manager,
            listeners: ListenersUnicastIP::new(),
            blocking_tasks: TaskTracker::new(),
            connections: None,
            programmatic_tls: None,
        }
    }

    /// Set the TLS 1.3 policy of the owning session. Without it, this manager
    /// refuses to listen and to dial.
    pub fn with_programmatic_tls(mut self, config: ProgrammaticTlsConfig) -> Self {
        self.programmatic_tls = Some(config);
        self
    }

    fn programmatic_tls(&self) -> ZResult<&ProgrammaticTlsConfig> {
        Ok(self.programmatic_tls.as_ref().ok_or_else(|| {
            zerror!("Bombay TLS links require programmatic KERI TLS 1.3 configuration")
        })?)
    }

    /// Track hostname lookups until they finish.
    pub fn with_blocking_tasks(mut self, tasks: TaskTracker) -> Self {
        self.blocking_tasks = tasks;
        self
    }

    fn resources(&self, permit: Option<OwnedSemaphorePermit>) -> TlsResources {
        TlsResources {
            permit,
            tasks: self.blocking_tasks.clone(),
        }
    }

    /// Share one connection limit across the TLS managers of a session.
    pub fn with_connection_limit(
        manager: NewLinkChannelSender,
        connections: Arc<Semaphore>,
    ) -> Self {
        Self {
            connections: Some(connections),
            ..Self::new(manager)
        }
    }
}

fn reserve_connection(
    connections: Option<&Arc<Semaphore>>,
) -> Result<Option<OwnedSemaphorePermit>, TryAcquireError> {
    connections
        .map(|connections| Arc::clone(connections).try_acquire_owned())
        .transpose()
}

#[async_trait]
impl LinkManagerUnicastTrait for LinkManagerUnicastTls {
    async fn new_link(&self, endpoint: EndPoint) -> ZResult<LinkUnicast> {
        let tls = self.programmatic_tls()?;
        let mut connection = self.resources(reserve_connection(self.connections.as_ref())?);
        let epaddr = endpoint.address();
        let epconf = endpoint.config();

        let server_name = get_tls_server_name(&epaddr)?;
        let addr = get_tls_addr(&epaddr, &mut connection).await?;

        // if both `iface`, and `bind` are present, return error
        if let (Some(_), Some(_)) = (epconf.get(BIND_INTERFACE), epconf.get(BIND_SOCKET)) {
            bail!(
                "Using Config options `iface` and `bind` in conjunction is unsupported at this time {} {:?}",
                BIND_INTERFACE,
                BIND_SOCKET
            )
        }

        // Initialize the TLS Config
        let options = TlsEndpointOptions::new(&epconf, &mut connection)
            .await
            .map_err(|e| zerror!(e => "Cannot configure TLS connection to {epaddr}"))?;
        let client_config = (tls.client_config)(&endpoint)
            .map_err(|e| zerror!(e => "Cannot configure TLS connection to {epaddr}"))?;
        let connector = TlsConnector::from(client_config);

        // Initialize the TcpStream
        let (tcp_stream, src_addr, dst_addr) = options
            .tcp_socket_config
            .new_link(&addr)
            .await
            .map_err(|e| {
                zerror!(
                    "Can not create a new TLS link bound to {:?}: {}",
                    server_name,
                    e
                )
            })?;

        // Initialize the TlsStream
        let tls_stream = timeout(
            options.handshake_timeout,
            connector.connect(server_name.to_owned(), tcp_stream),
        )
        .await
        .map_err(|e| zerror!(e => "TLS handshake with {epaddr} timed out"))?
        .map_err(|e| {
            zerror!(
                "Can not create a new TLS link bound to {:?}: {}",
                server_name,
                e
            )
        })?;

        let (_, tls_conn) = tls_stream.get_ref();
        let identity = verify_peer(
            tls_conn,
            VerifiedPeerDirection::OutboundServer(&endpoint),
            &tls.extract_peer_identity,
        )
        .map_err(|e| zerror!(e => "Refused TLS peer at {epaddr}"))?;
        let expiration_time = if options.close_link_on_expiration {
            get_cert_chain_expiration(&tls_conn.peer_certificates())?
        } else {
            None
        };
        let tls_stream = TlsStream::Client(tls_stream);

        let link = Arc::<LinkUnicastTls>::new_cyclic(|weak_link| {
            let expiration_manager = expiration_time.map(|expiration_time| {
                LinkCertExpirationManager::new(
                    weak_link.clone(),
                    src_addr,
                    dst_addr,
                    TLS_LOCATOR_PREFIX,
                    expiration_time,
                )
            });
            LinkUnicastTls::new(
                tls_stream,
                src_addr,
                dst_addr,
                LinkAuthId::KeriTls(identity),
                expiration_manager,
                connection.permit,
            )
        });

        Ok(LinkUnicast::from(link as Arc<dyn LinkUnicastTrait>))
    }

    async fn new_listener(&self, endpoint: EndPoint) -> ZResult<Locator> {
        let tls = self.programmatic_tls()?;
        let server_config = tls.server_config.clone().ok_or_else(|| {
            zerror!("The programmatic KERI TLS 1.3 configuration has no server configuration")
        })?;
        let epaddr = endpoint.address();
        let epconf = endpoint.config();

        let mut resources = self.resources(None);
        let addr = get_tls_addr(&epaddr, &mut resources).await?;
        let host = get_tls_host(&epaddr)?;

        // Initialize TlsConfig
        let options = TlsEndpointOptions::new(&epconf, &mut resources)
            .await
            .map_err(|e| zerror!(e => "Cannot configure TLS listener on {addr}"))?;

        // Initialize the TcpListener
        let (socket, local_addr) = options
            .tcp_socket_config
            .new_listener(&addr)
            .map_err(|e| zerror!("Can not create a new TLS listener on {}: {}", addr, e))?;

        let local_port = local_addr.port();

        // Initialize the TlsAcceptor
        let token = self.listeners.token.child_token();

        let task = {
            let listener_tls = ListenerTls {
                server_config,
                extract_peer_identity: tls.extract_peer_identity.clone(),
                handshake_timeout: options.handshake_timeout,
                close_link_on_expiration: options.close_link_on_expiration,
            };
            let token = token.clone();
            let manager = self.manager.clone();
            let connections = self.connections.clone();

            async move { accept_task(socket, listener_tls, token, manager, connections).await }
        };

        // Update the endpoint locator address
        let locator = Locator::new(
            endpoint.protocol(),
            format!("{host}:{local_port}"),
            endpoint.metadata(),
        )?;
        let endpoint = EndPoint::new(
            locator.protocol(),
            locator.address(),
            locator.metadata(),
            endpoint.config(),
        )?;
        self.listeners
            .add_listener(endpoint, local_addr, task, token)
            .await?;

        Ok(locator)
    }

    async fn del_listener(&self, endpoint: &EndPoint) -> ZResult<()> {
        if let Some(closed) = self.listeners.del_registered_listener(endpoint).await {
            return closed;
        }
        let epaddr = endpoint.address();
        let addr = get_tls_addr(&epaddr, &mut self.resources(None)).await?;
        self.listeners.del_listener(addr).await
    }

    async fn get_listeners(&self) -> Vec<EndPoint> {
        self.listeners.get_endpoints()
    }

    /// See [`zenoh_link_commons::ListenersUnicastIP::get_locators`].
    async fn get_locators(&self) -> Vec<Locator> {
        self.listeners.get_locators()
    }

    /// See [`zenoh_link_commons::ListenersUnicastIP::get_locators_noloopback`].
    async fn get_locators_noloopback(&self) -> Vec<Locator> {
        self.listeners.get_locators_noloopback()
    }
}

struct ListenerTls {
    server_config: ServerConfigSource,
    extract_peer_identity: PeerIdentityExtractor,
    handshake_timeout: Duration,
    close_link_on_expiration: bool,
}

async fn accept_task(
    socket: TcpListener,
    tls: ListenerTls,
    token: CancellationToken,
    manager: NewLinkChannelSender,
    connections: Option<Arc<Semaphore>>,
) -> ZResult<()> {
    let src_addr = socket.local_addr().map_err(|e| {
        let e = zerror!("Can not accept TLS connections: {}", e);
        tracing::warn!("{}", e);
        e
    })?;

    tracing::trace!("Ready to accept TLS connections on: {:?}", src_addr);
    let tls = Arc::new(tls);
    let mut handshakes = JoinSet::new();
    loop {
        tokio::select! {
            _ = token.cancelled() => break,

            Some(finished) = handshakes.join_next() => {
                if let Err(cause) = finished {
                    tracing::error!("TLS handshake task failed: {cause}");
                }
            }

            res = socket.accept(), if handshakes.len() < MAX_PENDING_HANDSHAKES => {
                match res {
                    Ok((tcp_stream, dst_addr)) => {
                        let connection = match reserve_connection(connections.as_ref()) {
                            Ok(connection) => connection,
                            Err(cause) => {
                                tracing::debug!("Refused TLS connection from {dst_addr}: {cause}");
                                continue;
                            }
                        };
                        // A peer that stalls its handshake must not delay the others.
                        let handshake = accept_link(
                            tcp_stream,
                            dst_addr,
                            Arc::clone(&tls),
                            token.child_token(),
                            manager.clone(),
                            connection,
                        );
                        handshakes.spawn_on(
                            handshake.with_current_subscriber(),
                            &ZRuntime::Acceptor,
                        );
                    }
                    Err(e) => {
                        tracing::warn!("{}. Hint: increase the system open file limit.", e);
                        // Throttle the accept loop upon an error
                        // NOTE: This might be due to various factors. However, the most common case is that
                        //       the process has reached the maximum number of open files in the system. On
                        //       Linux systems this limit can be changed by using the "ulimit" command line
                        //       tool. In case of systemd-based systems, this can be changed by using the
                        //       "sysctl" command line tool.
                        sleep(Duration::from_micros(*TLS_ACCEPT_THROTTLE_TIME)).await;
                    }
                }
            }
        }
    }

    // Free the address first, then wait for the handshakes, which observe the same cancellation.
    drop(socket);
    while handshakes.join_next().await.is_some() {}
    Ok(())
}

/// Authenticates one accepted connection and hands its link over to the transport manager.
async fn accept_link(
    tcp_stream: TcpStream,
    dst_addr: SocketAddr,
    tls: Arc<ListenerTls>,
    token: CancellationToken,
    manager: NewLinkChannelSender,
    connection: Option<OwnedSemaphorePermit>,
) {
    // Read per connection: a rotated certificate applies from here on.
    let acceptor = TlsAcceptor::from((tls.server_config)());
    let handshake = tokio::select! {
        _ = token.cancelled() => return,
        original = timeout(tls.handshake_timeout, acceptor.accept(tcp_stream)) => original,
    };
    let refusal = match handshake {
        Ok(Ok(tls_stream)) => {
            match authenticated_link(tls_stream, dst_addr, &tls, connection) {
                // Communicate the new link to the initial transport manager
                Ok(link) => {
                    if let Err(rejected) = manager.try_send(link) {
                        close_rejected(&rejected.into_inner(), dst_addr, tls.handshake_timeout)
                            .await;
                    }
                }
                Err(cause) => tracing::warn!("Refused TLS peer {dst_addr}: {cause}"),
            }
            return;
        }
        Ok(Err(cause)) => {
            drop(connection);
            format!("failed: {cause}")
        }
        Err(cause) => {
            drop(connection);
            format!("timed out: {cause}")
        }
    };
    tracing::warn!("TLS handshake from {dst_addr} {refusal}");
    // Hold the place among the pending handshakes to limit the rate of failures.
    let throttle = Duration::from_micros(*TLS_ACCEPT_THROTTLE_TIME);
    token.run_until_cancelled(sleep(throttle)).await;
}

/// Closes a link that the transport manager did not take. Its peer may already be gone, which
/// concerns no other connection.
async fn close_rejected(link: &LinkUnicast, dst_addr: SocketAddr, limit: Duration) {
    match timeout(limit, link.close()).await {
        Ok(Ok(())) => tracing::debug!("Closed the TLS link from {dst_addr}: not accepted"),
        Ok(Err(cause)) => tracing::debug!("Cannot close the TLS link from {dst_addr}: {cause}"),
        Err(cause) => tracing::debug!("Closing the TLS link from {dst_addr} took long: {cause}"),
    }
}

fn authenticated_link(
    tls_stream: ServerTlsStream<TcpStream>,
    dst_addr: SocketAddr,
    tls: &ListenerTls,
    connection: Option<OwnedSemaphorePermit>,
) -> ZResult<LinkUnicast> {
    let (tcp_stream, tls_conn) = tls_stream.get_ref();
    let src_addr = tcp_stream
        .local_addr()
        .map_err(|e| zerror!(e => "Cannot read the local address"))?;
    let identity = verify_peer(
        tls_conn,
        VerifiedPeerDirection::InboundClient,
        &tls.extract_peer_identity,
    )?;

    // Get certificate chain expiration
    let expiration_time = if tls.close_link_on_expiration {
        get_cert_chain_expiration(&tls_conn.peer_certificates())
            .map_err(|e| zerror!(e => "Cannot read the expiration of the client certificate"))?
    } else {
        None
    };

    tracing::debug!(
        "Accepted TLS connection on {:?}: {:?}. {:?}.",
        src_addr,
        dst_addr,
        identity
    );
    // Create the new link object
    let link = Arc::<LinkUnicastTls>::new_cyclic(|weak_link| {
        let expiration_manager = expiration_time.map(|expiration_time| {
            LinkCertExpirationManager::new(
                weak_link.clone(),
                src_addr,
                dst_addr,
                TLS_LOCATOR_PREFIX,
                expiration_time,
            )
        });
        LinkUnicastTls::new(
            TlsStream::Server(tls_stream),
            src_addr,
            dst_addr,
            LinkAuthId::KeriTls(identity),
            expiration_manager,
            connection,
        )
    });
    Ok(LinkUnicast::from(link as Arc<dyn LinkUnicastTrait>))
}

/// Identifies the peer of a completed handshake, or refuses the connection.
fn verify_peer(
    connection: &CommonState,
    direction: VerifiedPeerDirection<'_>,
    extract_peer_identity: &PeerIdentityExtractor,
) -> ZResult<VerifiedLinkIdentity> {
    let version = connection.protocol_version();
    if version != Some(ProtocolVersion::TLSv1_3) {
        bail!("negotiated {version:?} instead of TLS 1.3");
    }
    match connection.peer_certificates() {
        Some(certificates) if !certificates.is_empty() => {
            extract_peer_identity(certificates, direction)
        }
        _ => bail!("the peer presented no certificate"),
    }
}

/// Returns the minimum value of the `not_after` field in the given certificate chain.
/// Returns `None` if the input certificate chain is empty or `None`
fn get_cert_chain_expiration(
    cert_chain: &Option<&[rustls_pki_types::CertificateDer]>,
) -> ZResult<Option<OffsetDateTime>> {
    let mut link_expiration: Option<OffsetDateTime> = None;
    if let Some(remote_certs) = cert_chain {
        for cert in *remote_certs {
            let (_, cert) = X509Certificate::from_der(cert.as_ref())?;
            let cert_expiration = cert.validity().not_after.to_datetime();
            link_expiration = link_expiration
                .map(|current_min| current_min.min(cert_expiration))
                .or(Some(cert_expiration));
        }
    }
    Ok(link_expiration)
}
