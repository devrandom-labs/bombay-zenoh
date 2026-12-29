//
// Copyright (c) 2025 ZettaScale Technology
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

#[cfg(feature = "transport_tcp")]
mod interceptor_cache;
#[cfg(feature = "transport_tcp")]
mod link_weights;

#[cfg(all(feature = "transport_tls", feature = "unstable"))]
mod peer_revocation;
mod query_reply;
#[cfg(all(feature = "transport_tls", feature = "unstable"))]
mod response_final;
mod session;

#[cfg(all(feature = "transport_tls", feature = "unstable"))]
use std::time::Duration;

#[cfg(all(feature = "transport_tls", feature = "unstable"))]
use zenoh_config::Config;

#[cfg(all(feature = "transport_tls", feature = "unstable"))]
use crate::{
    api::session::open_tls_session,
    handlers::FifoChannelHandler,
    matching::{MatchingListener, MatchingStatus},
    Session,
};

/// Opens a session listening on an ephemeral TLS port and returns it with its endpoint.
#[cfg(all(feature = "transport_tls", feature = "unstable"))]
async fn listen(mut config: Config) -> (Session, String) {
    config
        .insert_json5("listen/endpoints", r#"["tls/localhost:0"]"#)
        .unwrap();
    let session = open_tls_session(config).await.unwrap();
    let locators = session.runtime().static_runtime().unwrap().get_locators();
    let locator = locators.first().unwrap().to_string();
    let endpoint = format!("tls/localhost:{}", locator.rsplit(':').next().unwrap());
    (session, endpoint)
}

/// Opens a session connected to `endpoint`.
#[cfg(all(feature = "transport_tls", feature = "unstable"))]
async fn connect(mut config: Config, endpoint: &str) -> Session {
    config
        .insert_json5("connect/endpoints", &format!(r#"["{endpoint}"]"#))
        .unwrap();
    open_tls_session(config).await.unwrap()
}

#[cfg(all(feature = "transport_tls", feature = "unstable"))]
async fn wait_matching(
    listener: &MatchingListener<FifoChannelHandler<MatchingStatus>>,
    matching: bool,
) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while listener.recv_async().await.unwrap().matching() != matching {}
    })
    .await
    .unwrap();
}
