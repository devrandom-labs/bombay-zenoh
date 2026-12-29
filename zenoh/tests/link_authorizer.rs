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
#![cfg(all(feature = "transport_tls", feature = "unstable"))]

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::time::{sleep, timeout};
use zenoh::{
    link::{BombayLinkAuthorizer, LinkFrameAction, LinkFrameAuthorizer, VerifiedLinkIdentity},
    query::Query,
    Config, Session, Wait,
};
use zenoh_test_tls::{cluster_member, cluster_router, federated, programmatic_tls, Trust};

const TIMEOUT: Duration = Duration::from_secs(20);
const ROUTER: &str = "B_router";

fn config(mode: &str, listen: &[&str], connect: &[String]) -> Config {
    let mut config = Config::default();
    for (path, value) in [
        ("mode", format!("{mode:?}")),
        ("listen/endpoints", format!("{listen:?}")),
        ("connect/endpoints", format!("{connect:?}")),
        ("connect/timeout_ms", "5000".to_owned()),
        ("connect/exit_on_failure", "true".to_owned()),
        ("scouting/multicast/enabled", "false".to_owned()),
        ("scouting/gossip/enabled", "false".to_owned()),
    ] {
        config.insert_json5(path, &value).unwrap();
    }
    config
}

async fn open_router(authorizer: Arc<dyn LinkFrameAuthorizer>) -> Session {
    zenoh::open(config("router", &["tls/127.0.0.1:0"], &[]))
        .with_programmatic_tls(programmatic_tls(&cluster_router(ROUTER), Trust::AnyCarrier))
        .with_link_authorizer(authorizer)
        .await
        .unwrap()
}

async fn open_peer(router: &Session, mode: &str, identity: &VerifiedLinkIdentity) -> Session {
    let endpoints = [router.bound_locators()[0].to_string()];
    zenoh::open(config(mode, &[], &endpoints))
        .with_programmatic_tls(programmatic_tls(identity, Trust::nodes([ROUTER])))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap()
}

/// Declares a queryable that answers each query with `answer`.
async fn serve(session: &Session, key: &'static str, answer: &'static str) {
    session
        .declare_queryable(key)
        .callback(move |query: Query| query.reply(key, answer).wait().unwrap())
        .background()
        .await
        .unwrap();
}

async fn ask(session: &Session, key: &str) -> Vec<String> {
    let replies = session.get(key).timeout(TIMEOUT).await.unwrap();
    let mut answers = vec![];
    while let Ok(reply) = replies.recv_async().await {
        let sample = reply.into_result().unwrap();
        answers.push(sample.payload().try_to_string().unwrap().into_owned());
    }
    answers
}

/// Repeats the query until its queryable is reachable.
async fn ask_until_served(session: &Session, key: &str) -> Vec<String> {
    timeout(TIMEOUT, async {
        loop {
            let answers = ask(session, key).await;
            if !answers.is_empty() {
                return answers;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{key} was never served"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_member_cannot_serve_queries_of_another_node() {
    for mode in ["client"] {
        let router = open_router(Arc::new(BombayLinkAuthorizer)).await;
        let peer_a = open_peer(&router, mode, &cluster_member("B_peer_a")).await;
        // A router does not relay between peers, which are expected to form a full mesh.
        let peer_b = open_peer(&router, "client", &cluster_member("B_peer_b")).await;

        // Declarations are processed in order, so once the last one is reachable the
        // router has judged the others.
        serve(&peer_a, "bombay/v1/mesh/node/B_peer_b/counter", "hijacked").await;
        serve(&peer_a, "bombay/v1/mesh/*/B_peer_b/counter", "hijacked").await;
        serve(&peer_a, "bombay/v1/mesh/node/B_peer_a/counter", "a").await;

        for asker in [&router, &peer_b] {
            assert_eq!(
                ask_until_served(asker, "bombay/v1/mesh/node/B_peer_a/counter").await,
                ["a"],
                "{mode}"
            );
            assert_eq!(
                ask(asker, "bombay/v1/mesh/node/B_peer_b/counter").await,
                [""; 0],
                "{mode}"
            );
        }
        for session in [peer_a, peer_b, router] {
            session.close().await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cluster_member_cannot_announce_another_node() {
    let router = open_router(Arc::new(BombayLinkAuthorizer)).await;
    let peer_a = open_peer(&router, "client", &cluster_member("B_peer_a")).await;
    let announcements = router
        .declare_subscriber("bombay/v1/mesh/discover/*")
        .await
        .unwrap();

    for (key, deletes) in [
        ("bombay/v1/mesh/discover/B_peer_b", false),
        ("bombay/v1/mesh/discover/B_peer_b", true),
        ("bombay/v1/mesh/discover/B_peer_a", false),
    ] {
        if deletes {
            peer_a.delete(key).await.unwrap();
        } else {
            peer_a.put(key, "here").await.unwrap();
        }
    }

    let first = timeout(TIMEOUT, announcements.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first.key_expr().as_str(),
        "bombay/v1/mesh/discover/B_peer_a"
    );
    assert!(announcements.try_recv().unwrap().is_none());
    peer_a.close().await.unwrap();
    router.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn federated_peer_only_reaches_the_federated_space() {
    for mode in ["client"] {
        let router = open_router(Arc::new(BombayLinkAuthorizer)).await;
        serve(&router, "bombay/v1/federated/node/B_router/svc", "service").await;
        serve(&router, "bombay/v1/mesh/node/B_router/internal", "secret").await;
        let guest = open_peer(&router, mode, &federated("B_guest")).await;

        assert_eq!(
            ask_until_served(&guest, "bombay/v1/federated/node/B_router/svc").await,
            ["service"],
            "{mode}"
        );
        for private in ["bombay/v1/mesh/node/B_router/internal", "bombay/v1/**"] {
            assert_eq!(ask(&guest, private).await, [""; 0], "{mode} {private}");
        }

        serve(
            &guest,
            "bombay/v1/federated/node/B_router/hijack",
            "hijacked",
        )
        .await;
        serve(&guest, "bombay/v1-ready/B_guest", "ready").await;
        assert_eq!(
            ask(&router, "bombay/v1-ready/B_guest").await,
            [""; 0],
            "{mode}"
        );
        assert_eq!(
            ask(&router, "bombay/v1/federated/node/B_router/hijack").await,
            [""; 0],
            "{mode}"
        );
        guest.close().await.unwrap();
        router.close().await.unwrap();
    }
}

type Frame = (String, LinkFrameAction, String);

/// Allows everything and records what it was asked.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<HashSet<Frame>>>);

impl LinkFrameAuthorizer for Recorder {
    fn allow_inbound(
        &self,
        peer: Option<&VerifiedLinkIdentity>,
        action: LinkFrameAction,
        key_expr: &str,
    ) -> bool {
        self.0.lock().unwrap().insert((
            peer.unwrap().node_aid.to_string(),
            action,
            key_expr.to_owned(),
        ));
        true
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorizer_judges_each_kind_of_frame() {
    let recorder = Recorder::default();
    let router = open_router(Arc::new(recorder.clone())).await;
    let peer = open_peer(&router, "client", &cluster_member("B_peer")).await;
    serve(&router, "router/service", "from router").await;

    peer.put("frame/put", "x").await.unwrap();
    peer.delete("frame/delete").await.unwrap();
    let _subscriber = peer.declare_subscriber("frame/subscriber").await.unwrap();
    let _token = peer
        .liveliness()
        .declare_token("frame/token")
        .await
        .unwrap();
    let _tokens = peer
        .liveliness()
        .declare_subscriber("frame/tokens")
        .await
        .unwrap();
    serve(&peer, "frame/service", "from peer").await;
    assert_eq!(ask(&peer, "router/service").await, ["from router"]);
    assert_eq!(
        ask_until_served(&router, "frame/service").await,
        ["from peer"]
    );

    let recorded = recorder.0.lock().unwrap().clone();
    for (action, key) in [
        (LinkFrameAction::Put, "frame/put"),
        (LinkFrameAction::Delete, "frame/delete"),
        (LinkFrameAction::DeclareSubscriber, "frame/subscriber"),
        (LinkFrameAction::DeclareToken, "frame/token"),
        (LinkFrameAction::DeclareSubscriber, "frame/tokens"),
        (LinkFrameAction::DeclareQueryable, "frame/service"),
        (LinkFrameAction::Query, "router/service"),
        (LinkFrameAction::Reply, "frame/service"),
    ] {
        let frame = ("B_peer".to_owned(), action, key.to_owned());
        assert!(recorded.contains(&frame), "{frame:?} in {recorded:?}");
    }
    peer.close().await.unwrap();
    router.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorizers_of_one_process_are_independent() {
    /// Refuses everything.
    struct Closed;
    impl LinkFrameAuthorizer for Closed {
        fn allow_inbound(
            &self,
            _: Option<&VerifiedLinkIdentity>,
            _: LinkFrameAction,
            _: &str,
        ) -> bool {
            false
        }
    }

    let closed = open_router(Arc::new(Closed)).await;
    let open = open_router(Arc::new(Recorder::default())).await;
    for (router, expected) in [(&closed, vec![]), (&open, vec!["x".to_owned()])] {
        serve(router, "any/service", "x").await;
        let peer = open_peer(router, "client", &cluster_member("B_peer")).await;
        assert_eq!(ask(&peer, "any/service").await, expected);
        peer.close().await.unwrap();
    }
    closed.close().await.unwrap();
    open.close().await.unwrap();
}
