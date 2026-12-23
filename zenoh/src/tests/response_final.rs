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
use std::time::Duration;

use zenoh_core::Wait as _;

use super::{connect, listen};
use crate::{
    api::session::tls_configuration,
    qos::CongestionControl,
    query::{ConsolidationMode, Query},
};

const KEY: &str = "test/response_final";
const QUERY_TIMEOUT: Duration = Duration::from_secs(60);
const PROMPT: Duration = Duration::from_secs(15);

/// The replier never waits for a batch, so its replies overrun the single-batch queue and
/// are dropped. The query must nevertheless be finalized long before it times out.
async fn congested_queries_complete(congestion_control: CongestionControl) {
    let mut config = tls_configuration();
    for (path, value) in [
        ("transport/link/tx/queue/size/data", "1"),
        (
            "transport/link/tx/queue/congestion_control/drop/wait_before_drop",
            "0",
        ),
        (
            "transport/link/tx/queue/congestion_control/drop/max_wait_before_drop_fragments",
            "0",
        ),
    ] {
        config.insert_json5(path, value).unwrap();
    }
    let (replier, endpoint) = listen(config).await;
    let reader = connect(tls_configuration(), &endpoint).await;

    let _queryable = replier
        .declare_queryable(KEY)
        .callback(|query: Query| {
            tokio::task::spawn_blocking(move || {
                for _ in 0..32 {
                    query.reply(KEY, vec![0_u8; 256 * 1024]).wait().unwrap();
                }
            });
        })
        .await
        .unwrap();
    let querier = reader.declare_querier(KEY).await.unwrap();
    super::wait_matching(&querier.matching_listener().await.unwrap(), true).await;

    for round in 0..10 {
        let replies = reader
            .get(KEY)
            .congestion_control(congestion_control)
            .consolidation(ConsolidationMode::None)
            .timeout(QUERY_TIMEOUT)
            .await
            .unwrap();
        tokio::time::timeout(PROMPT, async {
            while let Ok(reply) = replies.recv_async().await {
                reply.into_result().unwrap();
            }
        })
        .await
        .unwrap_or_else(|_| panic!("round {round}: ResponseFinal was not delivered"));
    }

    reader.close().await.unwrap();
    replier.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn congested_drop_queries_complete_without_timing_out() {
    congested_queries_complete(CongestionControl::Drop).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn congested_block_first_queries_complete_without_timing_out() {
    congested_queries_complete(CongestionControl::BlockFirst).await;
}
