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

use std::{sync::Arc, time::Duration};

use tokio::time::{sleep, timeout};
use zenoh::{
    link::{ProgrammaticTlsConfig, VerifiedLinkIdentity},
    Config, Session,
};
use zenoh_test_tls::{cluster_member, federated, programmatic_tls, Carrier, Trust};

const TIMEOUT: Duration = Duration::from_secs(20);

fn config(mode: &str, listen: &[&str], connect: &[String]) -> Config {
    let mut config = Config::default();
    for (path, value) in [
        ("mode", format!("{mode:?}")),
        ("listen/endpoints", format!("{listen:?}")),
        ("connect/endpoints", format!("{connect:?}")),
        ("connect/timeout_ms", "3000".to_owned()),
        ("connect/exit_on_failure", "true".to_owned()),
        ("scouting/multicast/enabled", "false".to_owned()),
        ("scouting/gossip/enabled", "false".to_owned()),
    ] {
        config.insert_json5(path, &value).unwrap();
    }
    config
}

async fn listen(address: &str, tls: ProgrammaticTlsConfig) -> Session {
    zenoh::open(config("router", &[address], &[]))
        .with_programmatic_tls(tls)
        .await
        .unwrap()
}

async fn dial(listener: &Session, tls: ProgrammaticTlsConfig) -> zenoh::Result<Session> {
    let endpoints = [listener.bound_locators()[0].to_string()];
    zenoh::open(config("client", &[], &endpoints))
        .with_programmatic_tls(tls)
        .await
}

async fn peer_identities(session: &Session) -> Vec<Option<VerifiedLinkIdentity>> {
    session
        .info()
        .links()
        .await
        .map(|link| link.keri_identity().cloned())
        .collect()
}

async fn await_peers(session: &Session, expected: &[Option<VerifiedLinkIdentity>]) {
    timeout(TIMEOUT, async {
        while peer_identities(session).await != expected {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the session never reported {expected:?}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_ends_expose_the_identity_proven_by_the_other() {
    let server = cluster_member("B_server");
    let client = federated("B_client");
    let listener = listen(
        "tls/127.0.0.1:0",
        programmatic_tls(&server, Trust::nodes(["B_client"])),
    )
    .await;
    let dialer = dial(
        &listener,
        programmatic_tls(&client, Trust::nodes(["B_server"])),
    )
    .await
    .unwrap();

    await_peers(&dialer, &[Some(server)]).await;
    await_peers(&listener, &[Some(client)]).await;
    let [link] = listener
        .info()
        .links()
        .await
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert_eq!(link.auth_identifier(), Some("B_client"));

    dialer.close().await.unwrap();
    listener.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bound_locators_report_the_assigned_port_once_open_resolves() {
    for host in ["127.0.0.1", "[::1]"] {
        let session = listen(
            &format!("tls/{host}:0"),
            programmatic_tls(&cluster_member("B_server"), Trust::AnyCarrier),
        )
        .await;
        let [locator] = session.bound_locators().try_into().unwrap();
        assert_eq!(locator.protocol().as_str(), "tls");
        let (bound_host, port) = locator.address().as_str().rsplit_once(':').unwrap();
        assert_eq!(bound_host, host);
        assert_ne!(port.parse::<u16>().unwrap(), 0);
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disjoint_clusters_share_a_process_without_trusting_each_other() {
    let policy = |node: &str, trusted| programmatic_tls(&cluster_member(node), trusted);
    let red = || Trust::nodes(["B_red_1", "B_red_2"]);
    let blue = || Trust::nodes(["B_blue_1", "B_blue_2"]);

    let red_1 = listen("tls/127.0.0.1:0", policy("B_red_1", red())).await;
    let blue_1 = listen("tls/127.0.0.1:0", policy("B_blue_1", blue())).await;
    let red_2 = dial(&red_1, policy("B_red_2", red())).await.unwrap();
    let blue_2 = dial(&blue_1, policy("B_blue_2", blue())).await.unwrap();

    // A listener refuses a foreign dialer even when that dialer trusts everyone.
    let intrusions = tokio::join!(
        dial(&blue_1, policy("B_red_2", red())),
        dial(&blue_1, policy("B_red_2", Trust::AnyCarrier)),
        dial(&red_1, policy("B_blue_2", blue())),
        dial(&red_1, policy("B_blue_2", Trust::AnyCarrier)),
    );
    let refused = [
        intrusions.0.is_err(),
        intrusions.1.is_err(),
        intrusions.2.is_err(),
        intrusions.3.is_err(),
    ];
    assert_eq!(refused, [true; 4]);

    let member = |node| [Some(cluster_member(node))];
    await_peers(&red_1, &member("B_red_2")).await;
    await_peers(&red_2, &member("B_red_1")).await;
    await_peers(&blue_1, &member("B_blue_2")).await;
    await_peers(&blue_2, &member("B_blue_1")).await;
    for session in [red_2, blue_2, red_1, blue_1] {
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_identity_extraction_closes_the_link() {
    let listener = listen(
        "tls/127.0.0.1:0",
        programmatic_tls(&cluster_member("B_server"), Trust::AnyCarrier),
    )
    .await;
    let mut tls = Carrier::new(&cluster_member("B_client")).programmatic_tls(Trust::AnyCarrier);
    tls.extract_peer_identity = Arc::new(|_, _| Err("the delegation was revoked".into()));

    assert!(dial(&listener, tls).await.is_err());
    await_peers(&listener, &[]).await;
    listener.close().await.unwrap();
}
