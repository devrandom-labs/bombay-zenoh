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

use tokio::sync::mpsc;
use zenoh_config::Config;
use zenoh_core::Wait as _;

use super::{connect, listen};
use crate::{
    api::session::tls_configuration,
    pubsub::Subscriber,
    query::{Query, Queryable},
    sample::{Locality, Sample},
    Session,
};

const TIMEOUT: Duration = Duration::from_secs(10);
const A: &str = "topic/a";
const B: &str = "topic/b";

type Samples = mpsc::UnboundedReceiver<(String, String)>;

fn configuration(mode: &str) -> Config {
    let mut config = tls_configuration();
    config
        .insert_json5("mode", &format!(r#""{mode}""#))
        .unwrap();
    config
}

/// Subscribes to every key, merging the samples in a single channel in their arrival order.
async fn subscribe(session: &Session, keys: &[&str]) -> (Vec<Subscriber<()>>, Samples) {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut subscribers = vec![];
    for key in keys {
        let tx = tx.clone();
        let subscriber = session
            .declare_subscriber(key.to_string())
            .callback(move |sample: Sample| {
                let payload = sample.payload().try_to_string().unwrap().into_owned();
                let _ = tx.send((sample.key_expr().to_string(), payload));
            })
            .await
            .unwrap();
        subscribers.push(subscriber);
    }
    (subscribers, rx)
}

async fn answer(session: &Session, key: &'static str) -> Queryable<()> {
    session
        .declare_queryable(key)
        .callback(move |query: Query| query.reply(key, "pong").wait().unwrap())
        .await
        .unwrap()
}

async fn wait_subscriber(session: &Session, key: &'static str) {
    let publisher = session
        .declare_publisher(key)
        .allowed_destination(Locality::Remote)
        .await
        .unwrap();
    super::wait_matching(&publisher.matching_listener().await.unwrap(), true).await;
}

async fn wait_queryable(session: &Session, key: &'static str) {
    let querier = session.declare_querier(key).await.unwrap();
    super::wait_matching(&querier.matching_listener().await.unwrap(), true).await;
}

async fn assert_answered(session: &Session, key: &str) {
    let replies = session.get(key).timeout(TIMEOUT).await.unwrap();
    let reply = replies.recv_async().await.unwrap();
    let sample = reply.into_result().unwrap();
    assert_eq!(sample.payload().try_to_string().unwrap(), "pong");
}

/// Samples of equal QoS stay ordered along a path, so receiving exactly `expected` proves that
/// any sample published before the last expected one was withheld and not merely late.
async fn assert_received(samples: &mut Samples, expected: &[(&str, &str)]) {
    for (key, payload) in expected {
        let sample = tokio::time::timeout(TIMEOUT, samples.recv()).await;
        let expected = (key.to_string(), payload.to_string());
        assert_eq!(sample.unwrap().unwrap(), expected);
    }
}

async fn put_both(session: &Session, payload: &str) {
    session.put(A, payload).await.unwrap();
    session.put(B, payload).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn router_withholds_only_the_revoked_key_from_the_revoked_peer() {
    let (router, endpoint) = listen(configuration("router")).await;
    let publisher = connect(configuration("client"), &endpoint).await;
    let peer = connect(configuration("client"), &endpoint).await;
    let bystander = connect(configuration("client"), &endpoint).await;

    let (_peer_subs, mut peer_samples) = subscribe(&peer, &[A, B]).await;
    let _peer_rpc = answer(&peer, "rpc/peer").await;
    let _peer_rpc_on_revoked_key = answer(&peer, A).await;
    let _publisher_rpc = answer(&publisher, "rpc/publisher").await;
    for key in [A, B] {
        wait_subscriber(&publisher, key).await;
    }
    wait_queryable(&publisher, "rpc/peer").await;
    wait_queryable(&publisher, A).await;
    wait_queryable(&peer, "rpc/publisher").await;

    put_both(&publisher, "granted").await;
    assert_received(&mut peer_samples, &[(A, "granted"), (B, "granted")]).await;

    // Single destination.
    assert!(router.revoke_peer_key_expr(peer.zid(), A).unwrap());
    assert!(!router.revoke_peer_key_expr(peer.zid(), A).unwrap());
    put_both(&publisher, "revoked").await;
    publisher.delete(A).await.unwrap();
    put_both(&publisher, "still revoked").await;
    assert_received(&mut peer_samples, &[(B, "revoked"), (B, "still revoked")]).await;

    // Several destinations: the other ones are unaffected.
    let (_bystander_subs, mut bystander_samples) = subscribe(&bystander, &[A, B]).await;
    // The router serves this query from its tables once the declarations sent before it are handled.
    assert_answered(&bystander, "rpc/publisher").await;
    put_both(&publisher, "shared").await;
    assert_received(&mut bystander_samples, &[(A, "shared"), (B, "shared")]).await;
    assert_received(&mut peer_samples, &[(B, "shared")]).await;

    // Queries are unaffected in both directions, even on the revoked key expression.
    assert_answered(&publisher, "rpc/peer").await;
    assert_answered(&publisher, A).await;
    assert_answered(&peer, "rpc/publisher").await;

    assert!(router
        .clear_peer_key_expr_revocation(peer.zid(), A)
        .unwrap());
    assert!(!router
        .clear_peer_key_expr_revocation(peer.zid(), A)
        .unwrap());
    put_both(&publisher, "restored").await;
    assert_received(&mut peer_samples, &[(A, "restored"), (B, "restored")]).await;

    for session in [bystander, peer, publisher, router] {
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publisher_revocation_matches_by_intersection_and_survives_reconnection() {
    let (publisher, endpoint) = listen(configuration("peer")).await;
    let mut config = configuration("peer");
    config.insert_json5("id", r#""abcdef""#).unwrap();
    let peer = connect(config.clone(), &endpoint).await;
    let zid = peer.zid();

    assert!(publisher.revoke_peer_key_expr(zid, "topic/*/x").unwrap());
    // Clearing requires the very same key expression.
    assert!(!publisher
        .clear_peer_key_expr_revocation(zid, "topic/a/x")
        .unwrap());
    assert!(publisher.revoke_peer_key_expr(zid, "not a//ke").is_err());

    let observer = publisher.declare_publisher(B).await.unwrap();
    let matching = observer.matching_listener().await.unwrap();
    let (subs, mut samples) = subscribe(&peer, &["topic/**"]).await;
    super::wait_matching(&matching, true).await;
    for key in ["topic/a/x", "topic/a/**", "topic/a/y", B] {
        publisher.put(key, "first").await.unwrap();
    }
    assert_received(&mut samples, &[("topic/a/y", "first"), (B, "first")]).await;

    drop(subs);
    super::wait_matching(&matching, false).await;
    peer.close().await.unwrap();
    let peer = connect(config, &endpoint).await;
    assert_eq!(peer.zid(), zid);
    let (_subs, mut samples) = subscribe(&peer, &["topic/**"]).await;
    super::wait_matching(&matching, true).await;
    publisher.put("topic/a/x", "second").await.unwrap();
    publisher.put(B, "second").await.unwrap();
    assert_received(&mut samples, &[(B, "second")]).await;

    peer.close().await.unwrap();
    publisher.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_is_relative_to_the_session_namespace() {
    let mut config = configuration("peer");
    config.insert_json5("namespace", r#""ns""#).unwrap();
    let (publisher, endpoint) = listen(config).await;
    let peer = connect(configuration("peer"), &endpoint).await;

    let (_subs, mut samples) = subscribe(&peer, &["ns/topic/*"]).await;
    wait_subscriber(&publisher, B).await;

    assert!(publisher.revoke_peer_key_expr(peer.zid(), A).unwrap());
    put_both(&publisher, "revoked").await;
    assert_received(&mut samples, &[("ns/topic/b", "revoked")]).await;

    assert!(publisher
        .clear_peer_key_expr_revocation(peer.zid(), A)
        .unwrap());
    put_both(&publisher, "restored").await;
    assert_received(
        &mut samples,
        &[("ns/topic/a", "restored"), ("ns/topic/b", "restored")],
    )
    .await;

    peer.close().await.unwrap();
    publisher.close().await.unwrap();
}
