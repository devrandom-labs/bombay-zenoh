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
#[path = "fixtures/managers.rs"]
mod managers;

use std::{convert::TryFrom, sync::Arc, time::Duration};

use managers::manager_builder;
use zenoh_core::ztimeout;
use zenoh_link::EndPoint;
use zenoh_protocol::core::{Address, WhatAmI, ZenohIdProto};
use zenoh_result::ZResult;
use zenoh_test::get_free_tcp_port;
use zenoh_transport::{
    multicast::TransportMulticast,
    unicast::{test_helpers::make_transport_manager_builder, TransportUnicast},
    DummyTransportPeerEventHandler, TransportEventHandler, TransportMulticastEventHandler,
    TransportPeer, TransportPeerEventHandler,
};

const TIMEOUT: Duration = Duration::from_secs(60);
const TIMEOUT_EXPECTED: Duration = Duration::from_secs(5);
const SLEEP: Duration = Duration::from_millis(100);

macro_rules! ztimeout_expected {
    ($f:expr) => {
        tokio::time::timeout(TIMEOUT_EXPECTED, $f).await.unwrap()
    };
}

#[cfg(test)]
#[derive(Default)]
struct SHRouterOpenClose;

impl TransportEventHandler for SHRouterOpenClose {
    fn new_unicast(
        &self,
        _peer: TransportPeer,
        _transport: TransportUnicast,
    ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
        Ok(Arc::new(DummyTransportPeerEventHandler))
    }

    fn new_multicast(
        &self,
        _transport: TransportMulticast,
    ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
        panic!();
    }
}

// Transport Handler for the client
struct SHClientOpenClose {}

impl SHClientOpenClose {
    fn new() -> Self {
        Self {}
    }
}

impl TransportEventHandler for SHClientOpenClose {
    fn new_unicast(
        &self,
        _peer: TransportPeer,
        _transport: TransportUnicast,
    ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
        Ok(Arc::new(DummyTransportPeerEventHandler))
    }

    fn new_multicast(
        &self,
        _transport: TransportMulticast,
    ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
        panic!();
    }
}

async fn openclose_transport(
    listen_endpoint: &EndPoint,
    connect_endpoint: &EndPoint,
    bind_addr: &Address<'_>,
    lowlatency_transport: bool,
) {
    /* [ROUTER] */
    let router_id = ZenohIdProto::try_from([1]).unwrap();

    let router_handler = Arc::new(SHRouterOpenClose);
    // Create the router transport manager
    let unicast = make_transport_manager_builder(
        #[cfg(feature = "transport_multilink")]
        2,
        lowlatency_transport,
    )
    .max_sessions(1);
    let router_manager = manager_builder("B_router")
        .whatami(WhatAmI::Router)
        .zid(router_id)
        .unicast(unicast)
        .build_test(router_handler.clone())
        .unwrap();

    /* [CLIENT] */
    let client01_id = ZenohIdProto::try_from([2]).unwrap();

    // Create the transport transport manager for the first client
    let unicast = make_transport_manager_builder(
        #[cfg(feature = "transport_multilink")]
        2,
        lowlatency_transport,
    )
    .max_sessions(1);
    let client01_manager = manager_builder("B_client01")
        .whatami(WhatAmI::Client)
        .zid(client01_id)
        .unicast(unicast)
        .build_test(Arc::new(SHClientOpenClose::new()))
        .unwrap();

    /* [1] */
    println!("\nTransport Open Close [1a1]");
    // Add the locator on the router
    let router_res = ztimeout!(router_manager.add_listener(listen_endpoint.clone()));
    println!("Transport Open Close [1a1]: {router_res:?}");
    assert!(router_res.is_ok());
    println!("Transport Open Close [1a2]");
    let locators = ztimeout!(router_manager.get_listeners());
    println!("Transport Open Close [1a2]: {locators:?}");
    assert_eq!(locators.len(), 1);

    // Open a first transport from the client to the router
    // -> This should be accepted
    let links_num = 1;

    println!("Transport Open Close [1c1]");
    let open_res =
        ztimeout_expected!(client01_manager.open_transport_unicast(connect_endpoint.clone()));
    println!("Transport Open Close [1c2]: {open_res:?}");
    assert!(open_res.is_ok());
    let c_ses1 = open_res.unwrap();
    println!("Transport Open Close [1d1]");
    let transports = ztimeout!(client01_manager.get_transports_unicast());
    println!("Transport Open Close [1d2]: {transports:?}");
    assert_eq!(transports.len(), 1);
    assert_eq!(c_ses1.get_zid().unwrap(), router_id);
    println!("Transport Open Close [1e1]");
    let links = c_ses1.get_links().unwrap();
    println!("Transport Open Close [1e2]: {links:?}");
    assert_eq!(links.len(), links_num);

    // Verify that the transport has been open on the router
    println!("Transport Open Close [1f1]");
    ztimeout!(async {
        loop {
            let transports = ztimeout!(router_manager.get_transports_unicast());
            let s = transports
                .iter()
                .find(|s| s.get_zid().unwrap() == client01_id);

            match s {
                Some(s) => {
                    let links = s.get_links().unwrap();
                    assert_eq!(links.len(), links_num);
                    break;
                }
                None => tokio::time::sleep(SLEEP).await,
            }
        }
    });

    // Check link on each side of connection
    // Expect Client to be bound to bind_addr
    // Expect Router to connect to bind_addr as foreign link
    println!("Transport Open Close [1f2]");
    ztimeout!(async {
        let router_transports = ztimeout!(router_manager.get_transports_unicast());
        let router_to_client_transport = router_transports
            .iter()
            .find(|s| s.get_zid().unwrap() == client01_id);

        let client_transports = ztimeout!(client01_manager.get_transports_unicast());
        let client_to_router_transport = client_transports
            .iter()
            .find(|s| s.get_zid().unwrap() == router_id);

        match (router_to_client_transport, client_to_router_transport) {
            (Some(r_to_c_tx), Some(c_to_r_tx)) => {
                let router_links = r_to_c_tx.get_links().unwrap();
                let client_links = c_to_r_tx.get_links().unwrap();

                println!("Transport Open Close [1f2]: {router_res:?}");
                println!("Router src {:?}", router_links[0].src);
                println!("Router dst {:?}", router_links[0].dst);
                println!("Client src {:?}", client_links[0].src);
                println!("Client dst {:?}", client_links[0].dst);
                println!("Bind Addr {bind_addr:?}");

                if bind_addr.as_str().contains("localhost") {
                    let mut iter = bind_addr.as_str().split(":");
                    let _host = iter.next();
                    let port = iter.next().unwrap();
                    // Create representation for Localhost in v4 and v6
                    let lh_ipv4 = format!("127.0.0.1:{port}");
                    let lh_ipv6 = format!("[::1]:{port}");
                    // Create addr for Localhost in v4 and v6
                    let addr_ipv4 = Address::from(lh_ipv4.as_str());
                    let addr_ipv6 = Address::from(lh_ipv6.as_str());
                    // Create addr for Localhost in v4 and v6
                    let router_check_ipv4 = router_links[0].dst.address() == addr_ipv4;
                    let router_check_ipv6 = router_links[0].dst.address() == addr_ipv6;
                    let client_check_ipv4 = client_links[0].src.address() == addr_ipv4;
                    let client_check_ipv6 = client_links[0].src.address() == addr_ipv6;
                    // Check either ipv4 or ipv6 bind
                    let check_ipv4 = client_check_ipv4 & router_check_ipv4;
                    let check_ipv6 = client_check_ipv6 & router_check_ipv6;

                    assert!(router_links[0].dst == client_links[0].src);
                    // Check either ipv4 or ipv6 bind
                    assert!(check_ipv4 | check_ipv6);
                } else {
                    assert!(router_links[0].dst == client_links[0].src);
                    assert!(router_links[0].dst.address() == *bind_addr);
                    assert!(client_links[0].src.address() == *bind_addr);
                }
            }
            _ => tokio::time::sleep(SLEEP).await,
        }
    });

    /* [2] */
    // Close the open transport on the client
    println!("\nTransport Open Close [2a1]");
    let res = ztimeout!(c_ses1.close());
    println!("Transport Open Close [2a2]: {res:?}");
    assert!(res.is_ok());
    println!("Transport Open Close [2b1]");
    let transports = ztimeout!(client01_manager.get_transports_unicast());
    println!("Transport Open Close [2b2]: {transports:?}");
    assert_eq!(transports.len(), 0);

    // Verify that the transport has been closed also on the router
    println!("Transport Open Close [2c1]");
    ztimeout!(async {
        loop {
            let transports = ztimeout!(router_manager.get_transports_unicast());
            let index = transports
                .iter()
                .find(|s| s.get_zid().unwrap() == client01_id);
            if index.is_none() {
                break;
            }
            tokio::time::sleep(SLEEP).await;
        }
    });

    // Wait a little bit
    tokio::time::sleep(SLEEP).await;

    ztimeout!(router_manager.close());
    ztimeout!(client01_manager.close());

    // Wait a little bit
    tokio::time::sleep(SLEEP).await;
}

#[cfg(feature = "transport_tls")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openclose_tls_only_connect_with_bind_restriction() {
    zenoh_util::init_log_from_env_or("error");
    let connect_port = get_free_tcp_port();
    let bind_addr_str = format!("localhost:{}", get_free_tcp_port());
    let bind_addr = Address::from(bind_addr_str.as_str());

    let connect_endpoint: EndPoint =
        (format!("tls/localhost:{}#bind={}", connect_port, bind_addr_str))
            .parse()
            .unwrap();
    let listen_endpoint: EndPoint = (format!("tls/localhost:{}", connect_port)).parse().unwrap();

    // should not connect to local interface and external address
    openclose_transport(&listen_endpoint, &connect_endpoint, &bind_addr, false).await;
}
