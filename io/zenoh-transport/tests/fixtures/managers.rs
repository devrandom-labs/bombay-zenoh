//
// Copyright (c) 2026 ZettaScale Technology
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
#[cfg(feature = "transport_tls")]
use zenoh_test_tls::open_tls;
use zenoh_transport::{TransportManager, TransportManagerBuilder};

/// A manager builder whose TLS links, when compiled in, present the carrier of `node_aid`.
pub(super) fn manager_builder(node_aid: &str) -> TransportManagerBuilder {
    let builder = TransportManager::builder();
    #[cfg(feature = "transport_tls")]
    let builder = builder.programmatic_tls(Some(open_tls(node_aid)));
    #[cfg(not(feature = "transport_tls"))]
    let _ = node_aid;
    builder
}
