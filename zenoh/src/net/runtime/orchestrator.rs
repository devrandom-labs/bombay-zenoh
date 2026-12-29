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
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::DerefMut,
    str::FromStr,
    time::Duration,
};

use futures::{prelude::*, stream::FuturesUnordered};
use socket2::{Domain, Socket, Type};
use tokio::{
    net::UdpSocket,
    sync::{futures::Notified, Mutex, Notify},
};
use tokio_util::sync::CancellationToken;
use zenoh_buffers::{
    reader::{DidntRead, HasReader},
    writer::HasWriter,
};
use zenoh_codec::{RCodec, WCodec, Zenoh080};
use zenoh_config::{
    get_global_connect_timeout, get_global_listener_timeout, unwrap_or_default,
    ConnectionRetryPeriod, ModeDependent,
};
use zenoh_link::{Locator, LocatorInspector};
use zenoh_protocol::{
    core::{
        whatami::WhatAmIMatcher, EndPoint, EndPoints, LocatorsStrategy, Metadata, PriorityRange,
        WhatAmI, ZenohIdProto,
    },
    scouting::{HelloProto, Scout, ScoutingBody, ScoutingMessage},
};
use zenoh_result::{bail, zerror, ZResult};

use super::{Runtime, RuntimeSession};
use crate::net::{common::AutoConnect, protocol::linkstate::LinkInfo};

const RCV_BUF_SIZE: usize = u16::MAX as usize;
const SCOUT_INITIAL_PERIOD: Duration = Duration::from_millis(1_000);
const SCOUT_MAX_PERIOD: Duration = Duration::from_millis(8_000);
const SCOUT_PERIOD_INCREASE_FACTOR: u32 = 2;

// TODO(fuzzypixelz): collapse per-interface scout sockets into one wildcard socket
// per address family. Select egress with `set_multicast_if_*` before send;
// serialize set+send because the socket option is mutable.
/// UDP scout socket for one multicast egress interface.
///
/// The socket is wildcard-bound; `iface` pins multicast egress via socket
/// options.[^mcast-if]
///
/// [^mcast-if]: [`Socket::set_multicast_if_v4`], [`Socket::set_multicast_if_v6`].
pub(crate) struct ScoutSocket {
    /// Wildcard-bound UDP socket used for Scout/Hello traffic.
    socket: UdpSocket,
    /// Interface address used for multicast egress and responder matching.
    iface: IpAddr,
}

impl ScoutSocket {
    /// Sends a multicast datagram through this socket's egress interface.
    async fn send_multicast(&self, buffer: &[u8], dst: SocketAddr) -> std::io::Result<usize> {
        self.socket.send_to(buffer, dst).await
    }
}

#[derive(Debug)]
pub enum Loop {
    Continue,
    Break,
}

#[derive(Default, Debug)]
pub(crate) struct PeerConnector {
    zid: Option<ZenohIdProto>,
    terminated: bool,
}

#[derive(Default, Debug)]
pub(crate) struct StartConditions {
    notify: Notify,
    peer_connectors: Mutex<Vec<PeerConnector>>,
}

impl StartConditions {
    pub(crate) fn notified(&self) -> Notified<'_> {
        self.notify.notified()
    }

    pub(crate) async fn add_peer_connector(&self) -> usize {
        let mut peer_connectors = self.peer_connectors.lock().await;
        peer_connectors.push(PeerConnector::default());
        peer_connectors.len() - 1
    }

    pub(crate) async fn add_peer_connector_zid(&self, zid: ZenohIdProto) {
        let mut peer_connectors = self.peer_connectors.lock().await;
        if !peer_connectors.iter().any(|pc| pc.zid == Some(zid)) {
            peer_connectors.push(PeerConnector {
                zid: Some(zid),
                terminated: false,
            })
        }
    }

    pub(crate) async fn set_peer_connector_zid(&self, idx: usize, zid: ZenohIdProto) {
        let mut peer_connectors = self.peer_connectors.lock().await;
        if let Some(peer_connector) = peer_connectors.get_mut(idx) {
            peer_connector.zid = Some(zid);
        }
    }

    pub(crate) async fn terminate_peer_connector(&self, idx: usize) {
        let mut peer_connectors = self.peer_connectors.lock().await;
        if let Some(peer_connector) = peer_connectors.get_mut(idx) {
            peer_connector.terminated = true;
        }
        if peer_connectors.iter().all(|pc| pc.terminated) {
            self.notify.notify_one()
        }
    }

    pub(crate) async fn terminate_peer_connector_zid(&self, zid: ZenohIdProto) {
        let mut peer_connectors = self.peer_connectors.lock().await;
        if let Some(peer_connector) = peer_connectors.iter_mut().find(|pc| pc.zid == Some(zid)) {
            peer_connector.terminated = true;
        } else {
            peer_connectors.push(PeerConnector {
                zid: Some(zid),
                terminated: true,
            })
        }
        if peer_connectors.iter().all(|pc| pc.terminated) {
            self.notify.notify_one()
        }
    }
}

impl Runtime {
    fn warn_if_oneof(peer_group: &EndPoints) {
        if let EndPoints::Locators(group) = peer_group {
            if matches!(group.strategy, LocatorsStrategy::OneOf) {
                tracing::warn!(
                    "connect.endpoints locator groups with strategy=oneOf are not implemented yet; \
                     falling back to current allOf behavior"
                );
            }
        }
    }

    pub(crate) async fn start_session(&mut self, request: &CancellationToken) -> ZResult<()> {
        if request.is_cancelled() {
            return Err(crate::session::SessionOpenCancelled.into());
        }
        let tasks = self.state.task_controller.clone();
        let start = self.start();
        tokio::pin!(start);
        tokio::select! {
            biased;
            () = request.cancelled() => {
                // Wake retry and scouting waits. Finish any native operation already
                // using a socket or blocking callback before draining the manager.
                let _ = tokio::join!(tasks.terminate_all_async(), start);
                Err(crate::session::SessionOpenCancelled.into())
            }
            result = &mut start => result,
        }
    }

    pub async fn start(&mut self) -> ZResult<()> {
        match self.whatami() {
            WhatAmI::Client => self.start_client().await,
            WhatAmI::Peer => self.start_peer().await,
            WhatAmI::Router => self.start_router().await,
        }
    }

    async fn start_client(&self) -> ZResult<()> {
        let (listeners, peers, scouting, listen, autoconnect, addr, ifaces, timeout, multicast_ttl) = {
            let guard = &self.state.config.lock();
            (
                guard
                    .listen()
                    .endpoints()
                    .client()
                    .unwrap_or(&vec![])
                    .clone(),
                guard
                    .connect()
                    .endpoints()
                    .client()
                    .unwrap_or(&vec![])
                    .clone(),
                unwrap_or_default!(guard.scouting().multicast().enabled()),
                *unwrap_or_default!(guard.scouting().multicast().listen().client()),
                *unwrap_or_default!(guard.scouting().multicast().autoconnect().client()),
                unwrap_or_default!(guard.scouting().multicast().address()),
                unwrap_or_default!(guard.scouting().multicast().interface()),
                std::time::Duration::from_millis(unwrap_or_default!(guard.scouting().timeout())),
                unwrap_or_default!(guard.scouting().multicast().ttl()),
            )
        };

        self.bind_listeners(&listeners).await?;

        self.ensure_starting()?;
        if scouting {
            if listen || peers.is_empty() {
                let ifaces = Runtime::get_interfaces(&ifaces);
                let mcast_socket = if listen {
                    Some(Runtime::bind_mcast_port(&addr, &ifaces, multicast_ttl).await?)
                } else {
                    None
                };
                if ifaces.is_empty() {
                    bail!("Unable to find multicast interface!")
                } else {
                    let sockets: Vec<ScoutSocket> = ifaces
                        .into_iter()
                        .filter_map(|iface| Runtime::bind_ucast_port(iface, multicast_ttl).ok())
                        .collect();
                    if sockets.is_empty() {
                        bail!("Unable to bind UDP port to any multicast interface!")
                    } else {
                        if peers.is_empty() {
                            self.connect_first(&sockets, autoconnect, &addr, timeout)
                                .await?
                        }
                        if let Some(mcast_socket) = mcast_socket {
                            let this = self.clone();
                            self.spawn_abortable(async move {
                                this.responder(&mcast_socket, &sockets).await;
                            });
                        }
                    }
                }
            }
            if !peers.is_empty() {
                self.connect_peers(&peers, true).await
            } else {
                Ok(())
            }
        } else if peers.is_empty() {
            bail!("No peer specified and multicast scouting deactivated!")
        } else {
            self.connect_peers(&peers, true).await
        }
    }

    async fn start_peer(&self) -> ZResult<()> {
        let (listeners, peers, scouting, wait_scouting, listen, autoconnect, addr, ifaces, delay) = {
            let guard = &self.state.config.lock();
            (
                guard.listen().endpoints().peer().unwrap_or(&vec![]).clone(),
                guard
                    .connect()
                    .endpoints()
                    .peer()
                    .unwrap_or(&vec![])
                    .clone(),
                unwrap_or_default!(guard.scouting().multicast().enabled()),
                unwrap_or_default!(guard.open().return_conditions().connect_scouted()),
                *unwrap_or_default!(guard.scouting().multicast().listen().peer()),
                AutoConnect::multicast(guard, WhatAmI::Peer, self.zid().into()),
                unwrap_or_default!(guard.scouting().multicast().address()),
                unwrap_or_default!(guard.scouting().multicast().interface()),
                Duration::from_millis(unwrap_or_default!(guard.scouting().delay())),
            )
        };

        self.bind_listeners(&listeners).await?;

        self.connect_peers(&peers, false).await?;

        self.ensure_starting()?;
        if scouting {
            self.start_scout(listen, autoconnect, addr, ifaces).await?;
        }

        if wait_scouting
            && (scouting || !peers.is_empty())
            && self
                .get_cancellation_token()
                .run_until_cancelled(tokio::time::timeout(
                    delay,
                    self.state.start_conditions.notified(),
                ))
                .await
                .is_some_and(|result| result.is_err())
            && !peers.is_empty()
        {
            tracing::warn!("Scouting delay elapsed before start conditions are met.");
        }
        Ok(())
    }

    async fn start_router(&self) -> ZResult<()> {
        let (listeners, peers, scouting, listen, autoconnect, addr, ifaces, delay) = {
            let guard = &self.state.config.lock();
            (
                guard
                    .listen()
                    .endpoints()
                    .router()
                    .unwrap_or(&vec![])
                    .clone(),
                guard
                    .connect()
                    .endpoints()
                    .router()
                    .unwrap_or(&vec![])
                    .clone(),
                unwrap_or_default!(guard.scouting().multicast().enabled()),
                *unwrap_or_default!(guard.scouting().multicast().listen().router()),
                AutoConnect::multicast(guard, WhatAmI::Router, self.zid().into()),
                unwrap_or_default!(guard.scouting().multicast().address()),
                unwrap_or_default!(guard.scouting().multicast().interface()),
                Duration::from_millis(unwrap_or_default!(guard.scouting().delay())),
            )
        };

        self.bind_listeners(&listeners).await?;

        self.connect_peers(&peers, false).await?;

        self.ensure_starting()?;
        if scouting {
            self.start_scout(listen, autoconnect, addr, ifaces).await?;
        }

        self.get_cancellation_token()
            .run_until_cancelled(tokio::time::sleep(delay))
            .await;
        Ok(())
    }

    async fn start_scout(
        &self,
        listen: bool,
        autoconnect: AutoConnect,
        addr: SocketAddr,
        ifaces: String,
    ) -> ZResult<()> {
        let multicast_ttl = {
            let config_guard = self.config().lock();
            let config = &config_guard;
            unwrap_or_default!(config.scouting().multicast().ttl())
        };
        let ifaces = Runtime::get_interfaces(&ifaces);
        let mcast_socket = Runtime::bind_mcast_port(&addr, &ifaces, multicast_ttl).await?;
        if !ifaces.is_empty() {
            let sockets: Vec<ScoutSocket> = ifaces
                .into_iter()
                .filter_map(|iface| Runtime::bind_ucast_port(iface, multicast_ttl).ok())
                .collect();
            if !sockets.is_empty() {
                let this = self.clone();
                match (listen, autoconnect.is_enabled()) {
                    (true, true) => {
                        self.spawn_abortable(async move {
                            tokio::select! {
                                _ = this.responder(&mcast_socket, &sockets) => {},
                                _ = this.autoconnect_all(
                                    &sockets,
                                    autoconnect,
                                    &addr
                                ) => {},
                            }
                        });
                    }
                    (true, false) => {
                        self.spawn_abortable(async move {
                            this.responder(&mcast_socket, &sockets).await;
                        });
                    }
                    (false, true) => {
                        self.spawn_abortable(async move {
                            this.autoconnect_all(&sockets, autoconnect, &addr).await
                        });
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    fn ensure_starting(&self) -> ZResult<()> {
        if self.get_cancellation_token().is_cancelled() {
            return Err(crate::session::SessionOpenCancelled.into());
        }
        Ok(())
    }

    async fn connect_peers(&self, peers: &[EndPoints], single_link: bool) -> ZResult<()> {
        self.ensure_starting()?;
        let timeout = self.get_global_connect_timeout();
        if timeout.is_zero() {
            self.connect_peers_impl(peers, single_link).await
        } else {
            let res = tokio::time::timeout(timeout, async {
                self.connect_peers_impl(peers, single_link).await
            })
            .await;
            match res {
                Ok(r) => r,
                Err(_) => {
                    let e = zerror!("Unable to connect to any of {:?}. Timeout!", peers);
                    tracing::warn!("{}", &e);
                    Err(e.into())
                }
            }
        }
    }

    async fn connect_peers_impl(&self, peers: &[EndPoints], single_link: bool) -> ZResult<()> {
        if single_link {
            self.connect_peers_single_link(peers).await
        } else {
            self.connect_peers_multiply_links(peers).await
        }
    }

    async fn connect_peers_single_link(&self, peers: &[EndPoints]) -> ZResult<()> {
        // The endpoints of all groups are retried together, so that one that does not answer
        // can not keep the next ones from being tried.
        let mut peers_to_retry = Vec::new();
        for peer_group in peers {
            Self::warn_if_oneof(peer_group);
            for peer in peer_group.as_vec() {
                self.ensure_starting()?;
                let endpoint = peer.clone();
                let retry_config = self.get_connect_retry_config(&endpoint);
                if retry_config.timeout().is_zero() || self.get_global_connect_timeout().is_zero() {
                    tracing::debug!(
                        "Try to connect: {:?}: global timeout: {:?}, retry: {:?}",
                        endpoint,
                        self.get_global_connect_timeout(),
                        retry_config
                    );
                    // try to connect directly when there is no timeout configuration
                    if self.peer_connector(endpoint).await.is_ok() {
                        return Ok(());
                    }
                } else {
                    peers_to_retry.push(endpoint);
                }
            }
        }

        // sequentially try to connect to one of the remaining peers
        // respecting connection retry delays
        self.peers_connector_retry(peers_to_retry, true)
            .await
            .map(|_| ())
            .map_err(|e| {
                let e = zerror!(e => "Unable to connect to any of {:?}! ", peers);
                tracing::warn!("{}", &e);
                e.into()
            })
    }

    async fn connect_peers_multiply_links(&self, peers: &[EndPoints]) -> ZResult<()> {
        for peer_group in peers {
            Self::warn_if_oneof(peer_group);
            for peer in peer_group.as_vec() {
                self.ensure_starting()?;
                let endpoint = peer.clone();
                let retry_config = self.get_connect_retry_config(&endpoint);
                tracing::debug!(
                    "Try to connect: {:?}: global timeout: {:?}, retry: {:?}",
                    endpoint,
                    self.get_global_connect_timeout(),
                    retry_config
                );
                if retry_config.timeout().is_zero() || self.get_global_connect_timeout().is_zero() {
                    // try to connect and exit immediately without retry
                    if let Err(e) = self.peer_connector(endpoint).await {
                        if retry_config.exit_on_failure {
                            return Err(e);
                        }
                    }
                } else if retry_config.exit_on_failure {
                    // try to connect with retry waiting
                    let _ = self.peer_connector_retry(endpoint).await;
                } else {
                    // try to connect in background
                    if let Err(e) = self.spawn_peer_connector(endpoint.clone()).await {
                        tracing::warn!("Error connecting to {}: {}", endpoint, e);
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    async fn peer_connector(&self, peer: EndPoint) -> ZResult<()> {
        let result = self
            .manager()
            .open_transport_unicast(peer.clone())
            .await
            .and_then(|transport| -> ZResult<_> {
                let cb = transport
                    .get_callback()?
                    .ok_or_else(|| zerror!("Transport closed immediately"))?;
                let session = cb
                    .as_any()
                    .downcast_ref::<super::RuntimeSession>()
                    .ok_or_else(|| zerror!("Unexpected callback type"))?;
                zwrite!(session.endpoints).insert(peer.clone());
                Ok(())
            });

        if let Err(e) = &result {
            tracing::warn!("Unable to connect to {}! {}", peer, e);
        }
        result
    }

    fn get_listen_retry_config(&self, endpoint: &EndPoint) -> zenoh_config::ConnectionRetryConf {
        let guard = &self.state.config.lock();
        zenoh_config::get_retry_config(guard, Some(endpoint), true)
    }

    fn get_connect_retry_config(&self, endpoint: &EndPoint) -> zenoh_config::ConnectionRetryConf {
        let guard = &self.state.config.lock();
        zenoh_config::get_retry_config(guard, Some(endpoint), false)
    }

    fn get_global_listener_timeout(&self) -> std::time::Duration {
        let guard = &self.state.config.lock();
        get_global_listener_timeout(guard)
    }

    fn get_global_connect_timeout(&self) -> std::time::Duration {
        let guard = &self.state.config.lock();
        get_global_connect_timeout(guard)
    }

    async fn bind_listeners(&self, listeners: &[EndPoint]) -> ZResult<()> {
        if listeners.is_empty() {
            tracing::debug!("Starting with no listener endpoints!");
            return Ok(());
        }
        let timeout = self.get_global_listener_timeout();
        if timeout.is_zero() {
            self.bind_listeners_impl(listeners).await
        } else {
            let res = tokio::time::timeout(timeout, async {
                self.bind_listeners_impl(listeners).await.ok()
            })
            .await;
            match res {
                Ok(_) => Ok(()),
                Err(e) => {
                    tracing::error!("Unable to open listeners: {}", e);
                    Err(Box::new(e))
                }
            }
        }
    }

    async fn bind_listeners_impl(&self, listeners: &[EndPoint]) -> ZResult<()> {
        for listener in listeners {
            self.ensure_starting()?;
            let endpoint = listener.clone();
            let retry_config = self.get_listen_retry_config(&endpoint);
            tracing::debug!("Try to add listener: {:?}: {:?}", endpoint, retry_config);
            if retry_config.timeout().is_zero() || self.get_global_listener_timeout().is_zero() {
                // try to add listener and exit immediately without retry
                if let Err(e) = self.add_listener(endpoint).await {
                    if retry_config.exit_on_failure {
                        return Err(e);
                    }
                };
            } else if retry_config.exit_on_failure {
                // try to add listener with retry waiting
                self.add_listener_retry(endpoint, retry_config).await
            } else {
                // try to add listener in background
                self.spawn_add_listener(endpoint, retry_config).await
            }
        }
        self.print_locators();
        Ok(())
    }

    async fn spawn_add_listener(
        &self,
        listener: EndPoint,
        retry_config: zenoh_config::ConnectionRetryConf,
    ) {
        let this = self.clone();
        self.spawn(async move {
            this.add_listener_retry(listener, retry_config).await;
            this.print_locators();
        });
    }

    async fn add_listener_retry(
        &self,
        listener: EndPoint,
        retry_config: zenoh_config::ConnectionRetryConf,
    ) {
        let mut period = retry_config.period();
        let cancellation = self.get_cancellation_token();
        while !cancellation.is_cancelled() {
            if self.add_listener(listener.clone()).await.is_ok() {
                break;
            }
            cancellation
                .run_until_cancelled(tokio::time::sleep(period.next_duration()))
                .await;
        }
    }

    async fn add_listener(&self, listener: EndPoint) -> ZResult<()> {
        let endpoint = listener.clone();
        match self.manager().add_listener(endpoint).await {
            Ok(listener) => tracing::debug!("Listener added: {}", listener),
            Err(err) => {
                tracing::warn!("Unable to open listener {}: {}", listener, err);
                return Err(err);
            }
        }
        Ok(())
    }

    fn print_locators(&self) {
        let locators = self.manager().get_locators();
        let locators_noloopback = self.manager().get_locators_noloopback();
        *self.state.locators.write().unwrap() = locators;
        *self.state.locators_noloopback.write().unwrap() = locators_noloopback.clone();
        for locator in &locators_noloopback {
            tracing::info!("Zenoh can be reached at: {}", locator);
        }
    }

    pub fn get_interfaces(names: &str) -> Vec<IpAddr> {
        if names == "auto" {
            let ifaces = zenoh_util::net::get_multicast_interfaces();
            if ifaces.is_empty() {
                tracing::warn!(
                    "Unable to find active, non-loopback multicast interface. Will use [::]."
                );
                vec![Ipv6Addr::UNSPECIFIED.into()]
            } else {
                ifaces
            }
        } else {
            names
                .split(',')
                .filter_map(|name| match name.trim().parse::<IpAddr>() {
                    Ok(addr) => Some(addr),
                    Err(_) => match zenoh_util::net::get_interface(name.trim()) {
                        Ok(opt_addr) => match opt_addr {
                            Some(addr) => Some(addr),
                            None => {
                                tracing::error!("Unable to find interface {}", name);
                                None
                            }
                        },
                        Err(err) => {
                            tracing::error!("Unable to find interface {}: {}", name, err);
                            None
                        }
                    },
                })
                .collect()
        }
    }

    pub async fn bind_mcast_port(
        sockaddr: &SocketAddr,
        ifaces: &[IpAddr],
        multicast_ttl: u32,
    ) -> ZResult<UdpSocket> {
        let socket = match Socket::new(Domain::for_address(*sockaddr), Type::DGRAM, None) {
            Ok(socket) => socket,
            Err(err) => {
                tracing::error!("Unable to create datagram socket: {}", err);
                bail!(err => "Unable to create datagram socket");
            }
        };
        if let Err(err) = socket.set_reuse_address(true) {
            tracing::error!("Unable to set SO_REUSEADDR option: {}", err);
            bail!(err => "Unable to set SO_REUSEADDR option");
        }
        let addr: IpAddr = {
            #[cfg(unix)]
            {
                sockaddr.ip()
            } // See UNIX Network Programmping p.212
            #[cfg(windows)]
            {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            }
        };
        match socket.bind(&SocketAddr::new(addr, sockaddr.port()).into()) {
            Ok(()) => tracing::debug!("UDP port bound to {}", sockaddr),
            Err(err) => {
                tracing::error!("Unable to bind UDP port {}: {}", sockaddr, err);
                bail!(err => "Unable to bind UDP port {}", sockaddr);
            }
        }

        match sockaddr.ip() {
            IpAddr::V6(addr) => match socket.join_multicast_v6(&addr, 0) {
                Ok(()) => {
                    tracing::debug!("Joined multicast group {} on interface 0", sockaddr.ip())
                }
                Err(err) => {
                    tracing::error!(
                        "Unable to join multicast group {} on interface 0: {}",
                        sockaddr.ip(),
                        err
                    );
                    bail!(err =>
                        "Unable to join multicast group {} on interface 0",
                        sockaddr.ip()
                    )
                }
            },
            IpAddr::V4(addr) => {
                for iface in ifaces {
                    if let IpAddr::V4(iface_addr) = iface {
                        match socket.join_multicast_v4(&addr, iface_addr) {
                            Ok(()) => tracing::debug!(
                                "Joined multicast group {} on interface {}",
                                sockaddr.ip(),
                                iface_addr,
                            ),
                            Err(err) => tracing::warn!(
                                "Unable to join multicast group {} on interface {}: {}",
                                sockaddr.ip(),
                                iface_addr,
                                err,
                            ),
                        }
                    } else {
                        tracing::warn!(
                            "Cannot join IpV4 multicast group {} on IpV6 iface {}",
                            sockaddr.ip(),
                            iface
                        );
                    }
                }
            }
        }
        tracing::info!("Listening scout messages on {}", sockaddr);

        // Must set to nonblocking according to the doc of tokio
        // https://docs.rs/tokio/latest/tokio/net/struct.UdpSocket.html#notes
        socket.set_nonblocking(true)?;
        socket.set_multicast_ttl_v4(multicast_ttl)?;

        if sockaddr.is_ipv6() && multicast_ttl > 1 {
            tracing::warn!("UDP Multicast TTL has been set to a value greater than 1 on a socket bound to an IPv6 address. This might not have the desired effect");
        }

        // UdpSocket::from_std requires a runtime even though it's a sync function
        let udp_socket = zenoh_runtime::ZRuntime::Net
            .block_in_place(async { UdpSocket::from_std(socket.into()) })?;
        Ok(udp_socket)
    }

    /// Binds a scout socket for `iface`.
    ///
    /// The socket is bound to the address-family wildcard; `iface` is selected
    /// with multicast egress socket options.[^mcast-if]
    ///
    /// [^mcast-if]: [`Socket::set_multicast_if_v4`], [`Socket::set_multicast_if_v6`].
    pub(crate) fn bind_ucast_port(iface: IpAddr, multicast_ttl: u32) -> ZResult<ScoutSocket> {
        let bind_addr = match iface {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = match Socket::new(Domain::for_address(bind_addr), Type::DGRAM, None) {
            Ok(socket) => socket,
            Err(err) => {
                tracing::warn!(
                    "Unable to create UDP scout socket for multicast interface {}: {}",
                    iface,
                    err
                );
                bail!(err => "Unable to create UDP scout socket for multicast interface {}", iface);
            }
        };

        match iface {
            IpAddr::V4(addr) => {
                if !addr.is_unspecified() {
                    socket.set_multicast_if_v4(&addr).map_err(|err| {
                        zerror!(
                            "Unable to select multicast interface {} on UDP scout socket: {}",
                            iface,
                            err
                        )
                    })?;
                }
                socket.set_multicast_ttl_v4(multicast_ttl).map_err(|err| {
                    zerror!(
                        "Unable to set multicast TTL {} on UDP scout socket for multicast interface {}: {}",
                        multicast_ttl,
                        iface,
                        err
                    )
                })?;
            }
            IpAddr::V6(addr) => {
                if !addr.is_unspecified() {
                    let idx = zenoh_util::net::get_index_of_interface(IpAddr::V6(addr))?;
                    socket.set_multicast_if_v6(idx).map_err(|err| {
                        zerror!(
                            "Unable to select multicast interface {} on UDP scout socket: {}",
                            iface,
                            err
                        )
                    })?;
                }
                socket.set_multicast_hops_v6(multicast_ttl).map_err(|err| {
                    zerror!(
                        "Unable to set multicast hop limit {} on UDP scout socket for multicast interface {}: {}",
                        multicast_ttl,
                        iface,
                        err
                    )
                })?;
            }
        }

        match socket.bind(&bind_addr.into()) {
            Ok(()) => {
                #[allow(clippy::or_fun_call)]
                let local_addr = socket
                    .local_addr()
                    .unwrap_or(bind_addr.into())
                    .as_socket()
                    .unwrap_or(bind_addr);
                tracing::debug!(
                    "UDP scout socket bound to {} for multicast interface {}",
                    local_addr,
                    iface
                );
            }
            Err(err) => {
                tracing::warn!(
                    "Unable to bind UDP scout socket to {} for multicast interface {}: {}",
                    bind_addr,
                    iface,
                    err
                );
                bail!(err => "Unable to bind UDP scout socket to {} for multicast interface {}", bind_addr, iface);
            }
        }

        // Must set to nonblocking according to the doc of tokio
        // https://docs.rs/tokio/latest/tokio/net/struct.UdpSocket.html#notes
        socket.set_nonblocking(true).map_err(|err| {
            zerror!(
                "Unable to make UDP scout socket non-blocking for multicast interface {}: {}",
                iface,
                err
            )
        })?;

        // UdpSocket::from_std requires a runtime even though it's a sync function
        let udp_socket = zenoh_runtime::ZRuntime::Net
            .block_in_place(async { UdpSocket::from_std(socket.into()) })
            .map_err(|err| {
                zerror!(
                    "Unable to create async UDP scout socket for multicast interface {}: {}",
                    iface,
                    err
                )
            })?;
        Ok(ScoutSocket {
            socket: udp_socket,
            iface,
        })
    }

    async fn spawn_peer_connector(&self, peer: EndPoint) -> ZResult<()> {
        if !LocatorInspector::default()
            .is_multicast(&peer.to_locator())
            .await?
        {
            let this = self.clone();
            let idx = self.state.start_conditions.add_peer_connector().await;
            let config_guard = this.config().lock();
            let config = &config_guard;
            let gossip = unwrap_or_default!(config.scouting().gossip().enabled());
            let wait_declares = unwrap_or_default!(config.open().return_conditions().declares());
            drop(config_guard);
            self.spawn(async move {
                if let Ok(zid) = this.peer_connector_retry(peer).await {
                    this.state
                        .start_conditions
                        .set_peer_connector_zid(idx, zid)
                        .await;
                }
                if !gossip && (!wait_declares || this.whatami() != WhatAmI::Peer) {
                    this.state
                        .start_conditions
                        .terminate_peer_connector(idx)
                        .await;
                }
            });
            Ok(())
        } else {
            bail!("Forbidden multicast endpoint in connect list!")
        }
    }

    async fn peers_connector_retry(
        &self,
        peers: Vec<EndPoint>,
        stop_after_first_connection: bool,
    ) -> ZResult<Vec<ZenohIdProto>> {
        async fn wait_next_peer_retry(
            peer: EndPoint,
            period: ConnectionRetryPeriod,
            wait_time: Duration,
            cancellation_token: CancellationToken,
        ) -> Option<(EndPoint, ConnectionRetryPeriod)> {
            tokio::select! {
                _ = tokio::time::sleep(wait_time) => {
                    Some((peer, period))
                }
                _ = cancellation_token.cancelled() => {
                    None
                }
            }
        }

        let mut connected_peers = Vec::new();

        let mut tasks = FuturesUnordered::new();
        let cancellation_token = self.get_cancellation_token();

        for peer in peers {
            let retry_config = self.get_connect_retry_config(&peer);
            let period = retry_config.period();
            tasks.push(wait_next_peer_retry(
                peer,
                period,
                Duration::ZERO,
                cancellation_token.clone(),
            ));
        }

        while let Some(task) = tasks.next().await {
            if let Some((peer, mut period)) = task {
                self.ensure_starting()?;
                tracing::debug!(
                    "Try to connect: {:?}: global timeout: {:?}, retry: {:?}",
                    peer,
                    self.get_global_connect_timeout(),
                    self.get_connect_retry_config(&peer)
                );
                let result = self
                    .manager()
                    .open_transport_unicast(peer.clone())
                    .await
                    .and_then(|transport| -> ZResult<_> {
                        let zid = transport.get_zid()?;
                        let cb = transport
                            .get_callback()?
                            .ok_or_else(|| zerror!("Transport closed immediately"))?;
                        let session = cb
                            .as_any()
                            .downcast_ref::<super::RuntimeSession>()
                            .ok_or_else(|| zerror!("Unexpected callback type"))?;
                        zwrite!(session.endpoints).insert(peer.clone());
                        Ok(zid)
                    });

                match result {
                    Ok(zid) => {
                        tracing::debug!("Successfully connected to configured peer {}", peer);
                        connected_peers.push(zid);
                        if stop_after_first_connection {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::debug!(
                            "Unable to connect to configured peer {}! {}. Retry in {:?}.",
                            peer,
                            e,
                            period.duration()
                        );
                        let wait_time = period.next_duration();
                        tasks.push(wait_next_peer_retry(
                            peer,
                            period,
                            wait_time,
                            cancellation_token.clone(),
                        ));
                    }
                }
            }
        }
        if connected_peers.is_empty() {
            bail!("Peer connector terminated without connecting to any endpoint")
        } else {
            Ok(connected_peers)
        }
    }

    async fn peer_connector_retry(&self, peer: EndPoint) -> ZResult<ZenohIdProto> {
        self.peers_connector_retry(vec![peer], true)
            .await
            .map(|peers| peers[0])
    }

    pub(crate) async fn scout<Fut, F>(
        sockets: &[ScoutSocket],
        matcher: WhatAmIMatcher,
        mcast_addr: &SocketAddr,
        cancellation: CancellationToken,
        f: F,
    ) where
        F: Fn(HelloProto) -> Fut + std::marker::Send + std::marker::Sync + Clone,
        Fut: Future<Output = Loop> + std::marker::Send,
        Self: Sized,
    {
        let send = async {
            let mut delay = SCOUT_INITIAL_PERIOD;

            let scout: ScoutingMessage = Scout {
                version: zenoh_protocol::VERSION,
                what: matcher,
                zid: None,
            }
            .into();
            let mut wbuf = vec![];
            let mut writer = wbuf.writer();
            let codec = Zenoh080::new();
            codec.write(&mut writer, &scout).unwrap();

            loop {
                for socket in sockets {
                    tracing::trace!(
                        "Send {:?} to {} on interface {}",
                        scout.body,
                        mcast_addr,
                        socket.iface
                    );
                    if let Err(err) = socket.send_multicast(wbuf.as_slice(), *mcast_addr).await {
                        tracing::debug!(
                            "Unable to send {:?} to {} on interface {}: {}",
                            scout.body,
                            mcast_addr,
                            socket.iface,
                            err
                        );
                    }
                }
                tokio::time::sleep(delay).await;
                if delay * SCOUT_PERIOD_INCREASE_FACTOR <= SCOUT_MAX_PERIOD {
                    delay *= SCOUT_PERIOD_INCREASE_FACTOR;
                }
            }
        };
        let finished = cancellation.child_token();
        let receivers = sockets.iter().map(move |socket| {
            let f = f.clone();
            let finished = finished.clone();
            async move {
                let mut buf = vec![0; RCV_BUF_SIZE];
                loop {
                    let Some(received) = finished
                        .run_until_cancelled(socket.socket.recv_from(&mut buf))
                        .await
                    else {
                        return;
                    };
                    match received {
                        Ok((n, peer)) => {
                            let mut reader = buf.as_slice()[..n].reader();
                            let codec = Zenoh080::new();
                            let res: Result<ScoutingMessage, DidntRead> = codec.read(&mut reader);
                            if let Ok(msg) = res {
                                tracing::trace!("Received {:?} from {}", msg.body, peer);
                                if let ScoutingBody::Hello(hello) = &msg.body {
                                    if matcher.matches(hello.whatami) {
                                        if let Loop::Break = f(hello.clone()).await {
                                            finished.cancel();
                                            break;
                                        }
                                    } else {
                                        tracing::warn!("Received unexpected Hello: {:?}", msg.body);
                                    }
                                }
                            } else {
                                tracing::trace!(
                                    "Received unexpected UDP datagram from {}: {:?}",
                                    peer,
                                    &buf.as_slice()[..n]
                                );
                            }
                        }
                        Err(e) => tracing::debug!("Error receiving UDP datagram: {}", e),
                    }
                }
            }
            .boxed()
        });
        let receive = async {
            let (_, _, remaining) = futures::future::select_all(receivers).await;
            // Discovery succeeds on the first matching peer, as before. When the
            // owner stops the runtime, also join callbacks already using a socket.
            if cancellation.is_cancelled() {
                futures::future::join_all(remaining).await;
            }
        };
        tokio::select! {
            _ = send => {},
            _ = receive => {},
        }
    }

    /// Returns `true` if a new Transport instance is established with `zid` or had already been established.
    #[must_use]
    async fn connect(&self, zid: &ZenohIdProto, scouted_locators: &[Locator]) -> bool {
        if scouted_locators.is_empty() {
            return false;
        }

        let Some(_pending) = self.reserve_connection(*zid) else {
            tracing::debug!("Already connecting to {}. Ignore.", zid);
            return false;
        };

        const ERR: &str = "Unable to connect to newly scouted peer";

        let configured_locators = self
            .state
            .config
            .lock()
            .connect()
            .endpoints()
            .get(self.whatami())
            .unwrap_or(&vec![])
            .iter()
            .flat_map(|e| e.as_vec())
            .map(|e| e.to_locator())
            .collect::<HashSet<_>>();

        let locators = scouted_locators
            .iter()
            .filter(|l| !configured_locators.contains(l))
            .collect::<Vec<&Locator>>();

        if locators.is_empty() {
            tracing::debug!(
                "Already connecting to locators of {} (connect configuration). Ignore.",
                zid
            );
            return false;
        }

        let manager = self.manager();

        let inspector = LocatorInspector::default();
        let cancellation = self.get_cancellation_token();
        for locator in locators {
            if cancellation.is_cancelled() {
                return false;
            }
            let is_multicast = match inspector.is_multicast(locator).await {
                Ok(im) => im,
                Err(e) => {
                    tracing::trace!("{} {} on {}: {}", ERR, zid, locator, e);
                    continue;
                }
            };

            let endpoint = locator.to_owned().into();
            let priorities = locator
                .metadata()
                .get(Metadata::PRIORITIES)
                .and_then(|p| PriorityRange::from_str(p).ok());
            let reliability = inspector.is_reliable(locator).ok();
            if !manager
                .get_transport_unicast(zid)
                .await
                .as_ref()
                .is_some_and(|t| {
                    t.get_links().is_ok_and(|ls| {
                        ls.iter().any(|l| {
                            l.priorities == priorities
                                && inspector.is_reliable(&l.dst).ok() == reliability
                        })
                    })
                })
            {
                if is_multicast {
                    match manager.open_transport_multicast(endpoint).await {
                        Ok(transport) => {
                            tracing::debug!(
                                "Successfully connected to newly scouted peer: {:?}",
                                transport
                            );
                        }
                        Err(e) => tracing::trace!("{} {} on {}: {}", ERR, zid, locator, e),
                    }
                } else {
                    match manager.open_transport_unicast_with_zid(endpoint, zid).await {
                        Ok(transport) => {
                            tracing::debug!(
                                "Successfully connected to newly scouted peer: {:?}",
                                transport
                            );
                        }
                        Err(e) => tracing::trace!("{} {} on {}: {}", ERR, zid, locator, e),
                    }
                }
            } else {
                tracing::trace!(
                    "Will not attempt to connect to {} via {}: already connected to this peer for this PriorityRange-Reliability pair",
                    zid, locator
                );
            }
        }

        if self.manager().get_transport_unicast(zid).await.is_none() {
            tracing::warn!(
                "Unable to connect to any locator of scouted peer {}: {:?}",
                zid,
                scouted_locators
            );
            false
        } else {
            true
        }
    }

    /// Returns `true` if a new Transport instance is established with `zid` or had already been established.
    pub async fn connect_peer(&self, zid: &ZenohIdProto, locators: &[Locator]) -> bool {
        let manager = self.manager();
        if zid != &manager.zid() {
            let has_unicast = manager.get_transport_unicast(zid).await.is_some();
            let has_multicast = {
                let mut hm = manager.get_transport_multicast(zid).await.is_some();
                for t in manager.get_transports_multicast().await {
                    if let Ok(l) = t.get_link() {
                        if let Some(g) = l.group.as_ref() {
                            hm |= locators.iter().any(|l| l == g);
                        }
                    }
                }
                hm
            };

            if !has_unicast && !has_multicast {
                tracing::debug!("Try to connect to peer {} via any of {:?}", zid, locators);
                self.connect(zid, locators).await
            } else {
                tracing::trace!("Already connected scouted peer: {}", zid);
                true
            }
        } else {
            true
        }
    }

    async fn connect_first(
        &self,
        sockets: &[ScoutSocket],
        what: WhatAmIMatcher,
        addr: &SocketAddr,
        timeout: std::time::Duration,
    ) -> ZResult<()> {
        let scout = async {
            Runtime::scout(
                sockets,
                what,
                addr,
                self.get_cancellation_token(),
                move |hello| async move {
                    tracing::info!("Found {:?}", hello);
                    if !hello.locators.is_empty() {
                        if self.connect(&hello.zid, &hello.locators).await {
                            return Loop::Break;
                        }
                    } else {
                        tracing::debug!("Received Hello with no locators: {:?}", hello);
                    }
                    Loop::Continue
                },
            )
            .await;
            Ok(())
        };
        let timeout = async {
            tokio::time::sleep(timeout).await;
            bail!("timeout")
        };
        tokio::select! {
            res = scout => { res },
            res = timeout => { res }
        }
    }

    async fn autoconnect_all(
        &self,
        ucast_sockets: &[ScoutSocket],
        autoconnect: AutoConnect,
        addr: &SocketAddr,
    ) {
        Runtime::scout(
            ucast_sockets,
            autoconnect.matcher(),
            addr,
            self.get_cancellation_token(),
            move |hello| async move {
                if hello.locators.is_empty() {
                    tracing::debug!("Received Hello with no locators: {:?}", hello);
                } else if autoconnect.should_autoconnect(hello.zid, hello.whatami) {
                    self.connect_peer(&hello.zid, &hello.locators).await;
                }
                Loop::Continue
            },
        )
        .await
    }

    /// Locators advertised in a scouting [`HelloProto`] to `peer`.
    ///
    /// Loopback peers get loopback locators; public locators intentionally
    /// exclude loopback.
    fn get_hello_locators(&self, peer: &SocketAddr) -> Vec<Locator> {
        if peer.ip().is_loopback() {
            self.get_locators()
        } else {
            self.get_locators_noloopback()
        }
    }

    async fn responder(&self, mcast_socket: &UdpSocket, ucast_sockets: &[ScoutSocket]) {
        fn get_best_match<'a>(
            addr: &IpAddr,
            sockets: &'a [ScoutSocket],
        ) -> Option<&'a ScoutSocket> {
            fn octets(addr: &IpAddr) -> Vec<u8> {
                match addr {
                    IpAddr::V4(addr) => addr.octets().to_vec(),
                    IpAddr::V6(addr) => addr.octets().to_vec(),
                }
            }
            fn matching_octets(addr: &IpAddr, sock: &ScoutSocket) -> usize {
                octets(addr)
                    .iter()
                    .zip(octets(&sock.iface))
                    .map(|(x, y)| x.cmp(&y))
                    .position(|ord| ord != std::cmp::Ordering::Equal)
                    .unwrap_or_else(|| octets(addr).len())
            }
            sockets.iter().max_by(|sock1, sock2| {
                matching_octets(addr, sock1).cmp(&matching_octets(addr, sock2))
            })
        }

        let mut buf = vec![0; RCV_BUF_SIZE];
        let local_addrs: Vec<SocketAddr> = ucast_sockets
            .iter()
            .filter_map(|sock| {
                sock.socket
                    .local_addr()
                    .ok()
                    .map(|addr| (sock.iface, addr.port()))
            })
            .map(|(iface, port)| SocketAddr::new(iface, port))
            .collect();
        tracing::debug!("Waiting for UDP datagram...");
        loop {
            let (n, peer) = mcast_socket.recv_from(&mut buf).await.unwrap();
            if local_addrs.contains(&peer) {
                tracing::trace!("Ignore UDP datagram from own socket");
                continue;
            }

            let mut reader = buf.as_slice()[..n].reader();
            let codec = Zenoh080::new();
            let res: Result<ScoutingMessage, DidntRead> = codec.read(&mut reader);
            if let Ok(msg) = res {
                tracing::trace!("Received {:?} from {}", msg.body, peer);
                if let ScoutingBody::Scout(Scout { what, .. }) = &msg.body {
                    if what.matches(self.whatami()) {
                        let mut wbuf = vec![];
                        let mut writer = wbuf.writer();
                        let codec = Zenoh080::new();

                        let zid = self.manager().zid();
                        let hello: ScoutingMessage = HelloProto {
                            version: zenoh_protocol::VERSION,
                            whatami: self.whatami(),
                            zid,
                            locators: self.get_hello_locators(&peer),
                        }
                        .into();
                        let socket = get_best_match(&peer.ip(), ucast_sockets).unwrap();
                        tracing::trace!(
                            "Send {:?} to {} on interface {}",
                            hello.body,
                            peer,
                            socket.iface
                        );
                        codec.write(&mut writer, &hello).unwrap();

                        if let Err(err) = socket.socket.send_to(wbuf.as_slice(), peer).await {
                            tracing::error!("Unable to send {:?} to {}: {}", hello.body, peer, err);
                        }
                    }
                }
            } else {
                tracing::trace!(
                    "Received unexpected UDP datagram from {}: {:?}",
                    peer,
                    &buf.as_slice()[..n]
                );
            }
        }
    }

    pub(super) fn closed_session(session: &RuntimeSession) {
        if session.runtime.is_closed() {
            return;
        }

        if zread!(session.endpoints).is_empty() {
            return;
        }
        if session.runtime.whatami() == WhatAmI::Client {
            session.runtime.restart_client_reconnect();
            return;
        }

        let endpoints = std::mem::take(zwrite!(session.endpoints).deref_mut());
        let mut peers = session.runtime.configured_connect_endpoints();
        peers.retain(|p| endpoints.contains(p));
        if !peers.is_empty() {
            let runtime = session.runtime.clone();
            session
                .runtime
                .spawn(async move { runtime.peers_connector_retry(peers, false).await });
        }
    }

    fn configured_connect_endpoints(&self) -> Vec<EndPoint> {
        let guard = self.state.config.lock();
        guard
            .connect()
            .endpoints()
            .get(self.state.whatami)
            .into_iter()
            .flatten()
            .flat_map(|group| group.clone().flatten())
            .collect()
    }

    /// Connects a client in the background to the first configured endpoint that answers.
    fn restart_client_reconnect(&self) {
        let peers = self.configured_connect_endpoints();
        let turn = self.get_cancellation_token().child_token();
        std::mem::replace(&mut *zlock!(self.state.client_reconnect), turn.clone()).cancel();
        if peers.is_empty() {
            return;
        }
        let runtime = self.clone();
        self.spawn(async move {
            turn.run_until_cancelled(runtime.peers_connector_retry(peers, true))
                .await
        });
    }

    pub(super) fn closed_link(session: &RuntimeSession, endpoint: EndPoint) {
        if session.runtime.whatami() == WhatAmI::Client {
            // Currently Client can have only one link,
            // so we process reconnect in closed_session
            return;
        }
        if session.runtime.is_closed() {
            return;
        }
        let endpoints = session
            .runtime
            .state
            .config
            .lock()
            .connect()
            .endpoints()
            .get(session.runtime.state.whatami)
            .unwrap_or(&vec![])
            .clone();
        let mut peers = vec![];
        for peer in endpoints {
            peers.extend(peer.flatten());
        }

        if peers.contains(&endpoint) && zwrite!(session.endpoints).remove(&endpoint) {
            let runtime = session.runtime.clone();
            session.runtime.spawn(async move {
                let _ = runtime.peer_connector_retry(endpoint).await;
            });
        }
    }

    #[allow(dead_code)]
    pub(crate) fn update_network(&self) -> ZResult<()> {
        let router = self.router();
        let _ctrl_lock = zlock!(router.tables.ctrl_lock);
        let mut wtables = zwrite!(router.tables.tables);
        let tables = &mut *wtables;
        for hat in tables.hats.values_mut() {
            hat.update_from_config(&router.tables, self)?;
        }
        Ok(())
    }

    pub(crate) fn get_links_info(&self) -> HashMap<ZenohIdProto, LinkInfo> {
        let router = self.router();
        let tables = zread!(router.tables.tables);
        tables
            .hats
            .values()
            .flat_map(|hat| hat.links_info().into_iter())
            .collect()
    }
}

/// The least time that a connection to an endpoint may take after its probe succeeded.
#[cfg(feature = "unstable")]
const MIN_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Result of probing configured priority connect endpoints on a live session.
#[cfg(feature = "unstable")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EndpointReprobeOutcome {
    /// Already connected to the highest-priority configured endpoint.
    AlreadyPreferred { endpoint: String },
    /// Migrated the live session link to a higher-priority reachable endpoint
    /// while preserving `ZenohId` and active declarations.
    Migrated {
        previous: Option<String>,
        selected: String,
    },
    /// No higher-priority endpoint was reachable; kept current connectivity unchanged.
    NoPreferredReachable { current: Option<String> },
}

#[cfg(feature = "unstable")]
fn clear_runtime_session_endpoints(transport: &zenoh_transport::unicast::TransportUnicast) {
    if let Ok(Some(cb)) = transport.get_callback() {
        if let Some(session) = cb.as_any().downcast_ref::<RuntimeSession>() {
            zwrite!(session.endpoints).clear();
        }
    }
}

#[cfg(feature = "unstable")]
fn read_runtime_session_endpoints(
    transport: &zenoh_transport::unicast::TransportUnicast,
) -> Vec<EndPoint> {
    let Ok(Some(cb)) = transport.get_callback() else {
        return Vec::new();
    };
    let Some(session) = cb.as_any().downcast_ref::<RuntimeSession>() else {
        return Vec::new();
    };
    let endpoints = zread!(session.endpoints).iter().cloned().collect();
    endpoints
}

#[cfg(feature = "unstable")]
impl Runtime {
    /// Runs `switch` to its end even if the caller stops waiting for it, because a client has no
    /// link in the middle of a switch.
    async fn run_endpoint_switch<T: Send + 'static>(
        &self,
        switch: impl Future<Output = ZResult<T>> + Send + 'static,
    ) -> ZResult<T> {
        let runtime = self.clone();
        self.spawn(async move {
            let closing = runtime.get_cancellation_token();
            closing
                .run_until_cancelled(async {
                    let _turn = runtime.state.endpoint_switch.lock().await;
                    switch.await
                })
                .await
                .unwrap_or_else(|| bail!("Session is closed"))
        })
        .await?
    }

    async fn probe_endpoint(&self, endpoint: &EndPoint, timeout: Duration) -> bool {
        matches!(
            tokio::time::timeout(timeout, self.manager().probe_unicast(endpoint.clone())).await,
            Ok(Ok(()))
        )
    }

    async fn connect_endpoint(&self, endpoint: &EndPoint, timeout: Duration) -> bool {
        matches!(
            tokio::time::timeout(timeout, self.peer_connector(endpoint.clone())).await,
            Ok(Ok(()))
        )
    }

    /// Returns the endpoint of a live link, preferably the first one of `endpoints`.
    async fn live_endpoint(&self, endpoints: &[EndPoint]) -> Option<EndPoint> {
        self.manager()
            .get_transports_unicast()
            .await
            .iter()
            .flat_map(read_runtime_session_endpoints)
            .min_by_key(|live| {
                endpoints
                    .iter()
                    .position(|configured| configured == live)
                    .unwrap_or(endpoints.len())
            })
    }

    /// Moves a client to `candidate`, or back to where it was if that fails.
    ///
    /// A client only accepts one link, so it must close the live one first. If no link can be
    /// established, the client keeps reconnecting in the background.
    async fn switch_client_link(&self, candidate: &EndPoint, timeout: Duration) -> bool {
        let previous = self.live_endpoint(&[]).await;
        zlock!(self.state.client_reconnect).cancel();
        for transport in self.manager().get_transports_unicast().await {
            clear_runtime_session_endpoints(&transport);
            if let Err(e) = transport.close().await {
                tracing::debug!("The replaced transport was already closed: {e}");
            }
        }
        if self.connect_endpoint(candidate, timeout).await {
            return true;
        }
        let restored = match &previous {
            Some(previous) => self.connect_endpoint(previous, timeout).await,
            None => false,
        };
        if !restored {
            self.restart_client_reconnect();
        }
        false
    }

    /// Probe higher-priority configured connect endpoints and switch the live
    /// session link when a more preferred endpoint is reachable, preserving
    /// `ZenohId` and repropagating active declarations.
    pub(crate) async fn reprobe_preferred_endpoints(
        &self,
        probe_timeout: Duration,
    ) -> ZResult<EndpointReprobeOutcome> {
        if self.is_closed() {
            bail!("Session is closed");
        }
        let runtime = self.clone();
        self.run_endpoint_switch(async move { runtime.switch_to_preferred(probe_timeout).await })
            .await
    }

    async fn switch_to_preferred(
        &self,
        probe_timeout: Duration,
    ) -> ZResult<EndpointReprobeOutcome> {
        let endpoints = self.configured_connect_endpoints();
        let current = self.live_endpoint(&endpoints).await;
        let current_index = current
            .as_ref()
            .and_then(|live| endpoints.iter().position(|configured| configured == live));
        if let (Some(0), Some(live)) = (current_index, &current) {
            return Ok(EndpointReprobeOutcome::AlreadyPreferred {
                endpoint: live.to_string(),
            });
        }
        let connect_timeout = probe_timeout.max(MIN_CONNECT_TIMEOUT);
        for candidate in endpoints
            .iter()
            .take(current_index.unwrap_or(endpoints.len()))
        {
            if !self.probe_endpoint(candidate, probe_timeout).await {
                continue;
            }
            let connected = if self.whatami() == WhatAmI::Client {
                self.switch_client_link(candidate, connect_timeout).await
            } else {
                self.connect_endpoint(candidate, connect_timeout).await
            };
            if connected {
                return Ok(EndpointReprobeOutcome::Migrated {
                    previous: current.as_ref().map(ToString::to_string),
                    selected: candidate.to_string(),
                });
            }
        }
        Ok(EndpointReprobeOutcome::NoPreferredReachable {
            current: self
                .live_endpoint(&endpoints)
                .await
                .map(|live| live.to_string()),
        })
    }

    /// Replace configured connect endpoints at runtime and reconcile live
    /// unicast transport links while preserving `ZenohId` and active
    /// declarations.
    ///
    /// A client keeps its live link until a new endpoint has authenticated itself. If none does,
    /// this returns an error, and the client uses the new endpoints once it loses the link.
    pub(crate) async fn update_connect_endpoints(
        &self,
        raw_endpoints: Vec<String>,
        probe_timeout: Duration,
    ) -> ZResult<Option<String>> {
        if self.is_closed() {
            bail!("Session is closed");
        }
        if raw_endpoints.is_empty() {
            bail!("Connect endpoints list cannot be empty");
        }
        let mut parsed = Vec::with_capacity(raw_endpoints.len());
        for raw in &raw_endpoints {
            parsed.push(EndPoint::from_str(raw)?);
        }
        let encoded = serde_json::to_string(&raw_endpoints)
            .map_err(|err| zerror!("Failed to serialize connect endpoints: {}", err))?;
        self.state
            .config
            .lock()
            .insert_json5("connect/endpoints", &encoded)?;
        self.state.config.notify("connect/endpoints");

        let runtime = self.clone();
        self.run_endpoint_switch(async move { runtime.switch_to_any(parsed, probe_timeout).await })
            .await
    }

    async fn switch_to_any(
        &self,
        parsed: Vec<EndPoint>,
        probe_timeout: Duration,
    ) -> ZResult<Option<String>> {
        let connect_timeout = probe_timeout.max(MIN_CONNECT_TIMEOUT);
        if self.whatami() == WhatAmI::Client {
            for candidate in &parsed {
                if self.live_endpoint(&parsed).await.as_ref() == Some(candidate)
                    || (self.probe_endpoint(candidate, probe_timeout).await
                        && self.switch_client_link(candidate, connect_timeout).await)
                {
                    return Ok(Some(candidate.to_string()));
                }
            }
            if self.live_endpoint(&parsed).await.is_none() {
                self.restart_client_reconnect();
            }
            bail!("Unable to connect to any updated endpoint in {:?}", parsed);
        } else {
            let active_transports = self.manager().get_transports_unicast().await;
            let desired: HashSet<EndPoint> = parsed.iter().cloned().collect();
            let mut already_open = HashSet::new();
            for transport in active_transports {
                let eps = read_runtime_session_endpoints(&transport);
                if !eps.is_empty() && eps.iter().all(|ep| !desired.contains(ep)) {
                    clear_runtime_session_endpoints(&transport);
                    let _ = transport.close().await;
                } else {
                    for ep in eps {
                        already_open.insert(ep);
                    }
                }
            }
            let mut selected = None;
            for candidate in &parsed {
                if already_open.contains(candidate) {
                    if selected.is_none() {
                        selected = Some(candidate.to_string());
                    }
                    continue;
                }
                if self.probe_endpoint(candidate, probe_timeout).await
                    && self.connect_endpoint(candidate, connect_timeout).await
                    && selected.is_none()
                {
                    selected = Some(candidate.to_string());
                }
            }
            Ok(selected)
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::{timeout, Duration};

    use super::*;
    #[cfg(feature = "transport_tls")]
    use crate::api::builders::close::{Closeable, Closee};
    use crate::{net::runtime::RuntimeBuilder, Config};

    #[cfg(feature = "transport_tls")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn first_discovered_peer_completes_while_another_interface_is_busy() {
        let iface = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let source = UdpSocket::bind((iface, 0)).await.unwrap();
        let sockets = [
            ScoutSocket {
                socket: UdpSocket::bind((iface, 0)).await.unwrap(),
                iface,
            },
            ScoutSocket {
                socket: UdpSocket::bind((iface, 0)).await.unwrap(),
                iface,
            },
        ];
        let slow = ZenohIdProto::rand();
        let peer = tokio::net::TcpListener::bind((iface, 0)).await.unwrap();
        let locator: Locator = format!("tls/{}", peer.local_addr().unwrap())
            .parse()
            .unwrap();
        let runtime = &RuntimeBuilder::new(crate::api::session::tls_configuration().into())
            .programmatic_tls(Some(crate::api::session::open_tls_config()))
            .build()
            .await
            .unwrap();
        let destination = source.local_addr().unwrap();
        let receive = Runtime::scout(
            &sockets,
            WhatAmI::Peer.into(),
            &destination,
            CancellationToken::new(),
            |hello| async move {
                if hello.zid == slow {
                    let _ = runtime.connect(&hello.zid, &hello.locators).await;
                    Loop::Continue
                } else {
                    Loop::Break
                }
            },
        );
        let send = async {
            let mut held = None;
            for (socket, zid) in sockets.iter().zip([slow, ZenohIdProto::rand()]) {
                let hello: ScoutingMessage = HelloProto {
                    version: zenoh_protocol::VERSION,
                    whatami: WhatAmI::Peer,
                    zid,
                    locators: vec![locator.clone()],
                }
                .into();
                let mut packet = Vec::new();
                Zenoh080::new().write(&mut packet.writer(), &hello).unwrap();
                source
                    .send_to(&packet, socket.socket.local_addr().unwrap())
                    .await
                    .unwrap();
                if zid == slow {
                    held = Some(peer.accept().await.unwrap());
                    assert!(runtime.reserve_connection(zid).is_none());
                }
            }
            held.unwrap()
        };
        let (_, _peer) = timeout(Duration::from_secs(3), async {
            tokio::join!(receive, send)
        })
        .await
        .unwrap();
        assert!(runtime.reserve_connection(slow).is_some());
        runtime.get_closee().close_inner(()).await;
    }

    #[tokio::test]
    async fn empty_scouted_locators_do_not_leave_connection_pending() {
        let runtime = RuntimeBuilder::new(Config::default())
            .build()
            .await
            .unwrap();
        let zid = ZenohIdProto::rand();

        assert!(!runtime.connect(&zid, &[]).await);
        assert!(!runtime.remove_pending_connection(&zid));
    }

    #[cfg(feature = "transport_tls")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn cancelled_discovery_skips_remaining_advertised_addresses() {
        let runtime = RuntimeBuilder::new(crate::api::session::tls_configuration().into())
            .programmatic_tls(Some(crate::api::session::open_tls_config()))
            .build()
            .await
            .unwrap();
        let first = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let second = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addresses = [
            format!("tls/{}", first.local_addr().unwrap())
                .parse()
                .unwrap(),
            format!("tls/{}", second.local_addr().unwrap())
                .parse()
                .unwrap(),
        ];
        let peer = ZenohIdProto::rand();
        let connect = runtime.connect(&peer, &addresses);
        tokio::pin!(connect);
        let socket = timeout(Duration::from_secs(3), async {
            tokio::select! {
                incoming = first.accept() => incoming.unwrap().0,
                result = &mut connect => panic!("first connection did not reach its listener: {result}"),
            }
        }).await.unwrap();
        runtime.state.task_controller.terminate_all_async().await;
        drop(socket);
        assert!(!timeout(Duration::from_secs(3), connect).await.unwrap());
        assert!(timeout(Duration::from_millis(40), second.accept())
            .await
            .is_err());
        assert!(runtime.reserve_connection(peer).is_some());
        runtime.get_closee().close_inner(()).await;
    }

    #[tokio::test]
    async fn configured_scouted_locator_does_not_leave_connection_pending() {
        let mut config = Config::default();
        config
            .insert_json5("connect/endpoints", r#"["tcp/localhost:12345"]"#)
            .unwrap();
        let runtime = RuntimeBuilder::new(config).build().await.unwrap();
        let zid = ZenohIdProto::rand();
        let locator = "tcp/localhost:12345".parse().unwrap();

        assert!(!runtime.connect(&zid, &[locator]).await);
        assert!(!runtime.remove_pending_connection(&zid));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scout_sender_can_multicast_on_loopback() {
        let iface = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let group = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 224));
        let rx = Runtime::bind_mcast_port(&SocketAddr::new(group, 0), &[iface], 1)
            .await
            .unwrap();
        let dst = SocketAddr::new(group, rx.local_addr().unwrap().port());
        let tx = Runtime::bind_ucast_port(iface, 1).unwrap();
        let payload = b"zenoh loopback multicast regression";

        let sent = tx.send_multicast(payload, dst).await.unwrap();
        assert_eq!(sent, payload.len());

        let mut buf = [0; 256];
        let (n, _) = timeout(Duration::from_secs(2), rx.recv_from(&mut buf))
            .await
            .expect("timed out waiting for loopback multicast packet")
            .unwrap();
        assert_eq!(&buf[..n], payload);
    }

    #[cfg(all(feature = "transport_tls", feature = "unstable"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_reprobes_higher_priority_endpoint_and_updates_endpoints_preserving_zid() {
        use zenoh_core::Wait as _;

        let primary_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_port = primary_listener.local_addr().unwrap().port();
        drop(primary_listener);

        let fallback_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_port = fallback_listener.local_addr().unwrap().port();
        drop(fallback_listener);

        let third_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let third_port = third_listener.local_addr().unwrap().port();
        drop(third_listener);

        let primary_ep = format!("tls/localhost:{primary_port}");
        let fallback_ep = format!("tls/localhost:{fallback_port}");
        let third_ep = format!("tls/localhost:{third_port}");

        // Start only the fallback router initially.
        let mut fallback_cfg = crate::api::session::tls_configuration();
        fallback_cfg.insert_json5("mode", r#""router""#).unwrap();
        fallback_cfg
            .insert_json5("listen/endpoints", &format!(r#"["{fallback_ep}"]"#))
            .unwrap();
        let fallback_router = crate::api::session::open_tls_session(fallback_cfg)
            .await
            .unwrap();

        // Client configured with [primary, fallback]: connects to fallback while primary is down.
        let mut client_cfg = crate::api::session::tls_configuration();
        client_cfg.insert_json5("mode", r#""client""#).unwrap();
        client_cfg
            .insert_json5(
                "connect/endpoints",
                &format!(r#"["{primary_ep}", "{fallback_ep}"]"#),
            )
            .unwrap();
        let client = crate::api::session::open_tls_session(client_cfg)
            .await
            .unwrap();
        let original_zid = client.zid();

        // Declare a queryable BEFORE migrating; verify it continues working after fail-back.
        let _qabl = client
            .declare_queryable("bombay/reprobe/ping")
            .callback(|query| {
                let key = query.key_expr().clone();
                let _ = query.reply(key, "pong").wait();
            })
            .await
            .unwrap();

        // While primary is still offline, reprobe keeps fallback untouched.
        let before = client
            .reprobe_preferred_endpoints(Duration::from_millis(150))
            .await
            .unwrap();
        assert_eq!(
            before,
            EndpointReprobeOutcome::NoPreferredReachable {
                current: Some(fallback_ep.clone())
            }
        );

        // Bring primary router online and reprobe -> migrates cleanly while keeping ZenohId.
        let mut primary_cfg = crate::api::session::tls_configuration();
        primary_cfg.insert_json5("mode", r#""router""#).unwrap();
        primary_cfg
            .insert_json5("listen/endpoints", &format!(r#"["{primary_ep}"]"#))
            .unwrap();
        let primary_router = crate::api::session::open_tls_session(primary_cfg)
            .await
            .unwrap();

        let migrated = client
            .reprobe_preferred_endpoints(Duration::from_millis(500))
            .await
            .unwrap();
        assert_eq!(
            migrated,
            EndpointReprobeOutcome::Migrated {
                previous: Some(fallback_ep),
                selected: primary_ep.clone(),
            }
        );
        assert_eq!(client.zid(), original_zid);

        // Second reprobe reports AlreadyPreferred.
        let already = client
            .reprobe_preferred_endpoints(Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(
            already,
            EndpointReprobeOutcome::AlreadyPreferred {
                endpoint: primary_ep
            }
        );

        // Queryable declared before migration is repropagated onto primary_router!
        let mut pong = None;
        for _ in 0..30 {
            let replies = primary_router
                .get("bombay/reprobe/ping")
                .timeout(Duration::from_millis(500))
                .await
                .unwrap();
            if let Ok(reply) = replies.recv_async().await {
                pong = Some(
                    reply
                        .result()
                        .unwrap()
                        .payload()
                        .try_to_string()
                        .unwrap()
                        .into_owned(),
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(pong.as_deref(), Some("pong"));

        // Dynamic update_connect_endpoints switches cleanly to third_router with same ZenohId.
        let mut third_cfg = crate::api::session::tls_configuration();
        third_cfg.insert_json5("mode", r#""router""#).unwrap();
        third_cfg
            .insert_json5("listen/endpoints", &format!(r#"["{third_ep}"]"#))
            .unwrap();
        let third_router = crate::api::session::open_tls_session(third_cfg)
            .await
            .unwrap();

        let updated = client
            .update_connect_endpoints(vec![third_ep.clone()], Duration::from_millis(500))
            .await
            .unwrap();
        assert_eq!(updated, Some(third_ep));
        assert_eq!(client.zid(), original_zid);

        let mut pong_third = None;
        for _ in 0..30 {
            let replies = third_router
                .get("bombay/reprobe/ping")
                .timeout(Duration::from_millis(500))
                .await
                .unwrap();
            if let Ok(reply) = replies.recv_async().await {
                pong_third = Some(
                    reply
                        .result()
                        .unwrap()
                        .payload()
                        .try_to_string()
                        .unwrap()
                        .into_owned(),
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(pong_third.as_deref(), Some("pong"));

        client.close().await.unwrap();
        third_router.close().await.unwrap();
        primary_router.close().await.unwrap();
        fallback_router.close().await.unwrap();
    }
}
