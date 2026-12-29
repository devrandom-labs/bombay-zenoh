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
    any::Any,
    collections::HashSet,
    panic::AssertUnwindSafe,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};

use futures::FutureExt;
use socket2::SockRef;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
    time::{sleep, timeout},
};
use zenoh::{
    key_expr::keyexpr,
    link::{
        BombayLinkAuthorizer, LinkFrameAction, LinkFrameAuthorizer, ProgrammaticTlsConfig,
        VerifiedLinkIdentity, VerifiedLinkScope,
    },
    query::{Query, ReplyKeyExpr},
    sample::SampleKind,
    session::EndpointReprobeOutcome,
    Config, Session, Wait,
};
use zenoh_buffers::{reader::HasReader, writer::HasWriter};
use zenoh_codec::{RCodec, WCodec, Zenoh080};
use zenoh_link::{
    tls::LinkManagerUnicastTls, EndPoint, Link as LinkCommons, LinkManagerUnicastTrait,
};
use zenoh_protocol::{
    core::{Bits, Field, Reliability, Resolution, WhatAmI, ZenohIdProto},
    network::{
        interest::{self, InterestMode, InterestOptions},
        Interest, NetworkBodyMut, NetworkMessageMut,
    },
    transport::{InitSyn, OpenSyn, TransportBody, TransportMessage},
};
use zenoh_result::ZResult;
use zenoh_test_tls::{
    cluster_member, cluster_router, federated, programmatic_tls, read_identity, Carrier, Trust,
};
use zenoh_transport::{
    unicast::TransportUnicast, DummyTransportEventHandler, DummyTransportMulticastEventHandler,
    DummyTransportPeerEventHandler, TransportEventHandler, TransportManager,
    TransportMulticastEventHandler, TransportPeer, TransportPeerEventHandler,
};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const SHORT_POLL: Duration = Duration::from_millis(20);
const ROUTER_AID: &str = "B_router";

const ALL_ACTIONS: [LinkFrameAction; 8] = [
    LinkFrameAction::DeclareQueryable,
    LinkFrameAction::DeclareSubscriber,
    LinkFrameAction::DeclareToken,
    LinkFrameAction::Put,
    LinkFrameAction::Delete,
    LinkFrameAction::Query,
    LinkFrameAction::Reply,
    LinkFrameAction::LinkState,
];

// ============================================================================
// Part 1: Zero-Shared-Code Independent Reference-Model Specification
// ============================================================================

/// Pure, zero-shared-code validator for Zenoh canonical key expressions.
/// Does NOT call `zenoh::key_expr::keyexpr` or any Zenoh helper.
fn spec_is_valid_canon_keyexpr(raw: &str) -> bool {
    if raw.is_empty() || raw.starts_with('/') || raw.ends_with('/') {
        return false;
    }
    let chunks: Vec<&str> = raw.split('/').collect();
    for (idx, chunk) in chunks.iter().copied().enumerate() {
        if chunk.is_empty() || chunk.contains('#') || chunk.contains('?') {
            return false;
        }
        if chunk.starts_with('*') {
            if chunk != "*" && chunk != "**" {
                return false;
            }
            if chunk == "**"
                && chunks
                    .get(idx + 1)
                    .is_some_and(|next| next.starts_with('*'))
            {
                return false;
            }
            continue;
        }
        if chunk == "$*" {
            return false;
        }
        let bytes = chunk.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'*' => return false,
                b'$' => {
                    if bytes.get(i + 1) != Some(&b'*') {
                        return false;
                    }
                    if bytes.get(i + 2) == Some(&b'$') {
                        return false;
                    }
                    i += 2;
                }
                _ => i += 1,
            }
        }
    }
    true
}

/// Independent check for whether `chunks` is included in `"bombay/v1-ready/*"`.
fn spec_within_readiness(chunks: &[&str]) -> bool {
    chunks.len() == 3
        && chunks[0] == "bombay"
        && chunks[1] == "v1-ready"
        && chunks[2] != "**"
        && !chunks[2].starts_with('@')
}

/// Independent check for whether `chunks` is included in `"bombay/v1/federated/**"`.
fn spec_within_federated(chunks: &[&str]) -> bool {
    chunks.len() >= 3
        && chunks[0] == "bombay"
        && chunks[1] == "v1"
        && chunks[2] == "federated"
        && chunks[3..].iter().all(|chunk| !chunk.starts_with('@'))
}

/// Independent check for whether a single valid Zenoh keyexpr chunk can match `literal`
/// (where `literal` is an ASCII non-verbatim owner marker `"node"` or `"discover"`).
fn spec_chunk_can_match_marker(pattern: &str, literal: &str) -> bool {
    if pattern.starts_with('@') {
        return false;
    }
    if pattern == "*" || pattern == "**" {
        return true;
    }
    if !pattern.contains("$*") {
        return pattern == literal;
    }
    let parts: Vec<&str> = pattern.split("$*").collect();
    let Some(first) = parts.first().copied() else {
        return false;
    };
    let Some(last) = parts.last().copied() else {
        return false;
    };
    let Some(after_prefix) = literal.strip_prefix(first) else {
        return false;
    };
    let Some(mut middle) = after_prefix.strip_suffix(last) else {
        return false;
    };
    for needle in &parts[1..parts.len() - 1] {
        let Some(pos) = middle.find(needle) else {
            return false;
        };
        middle = &middle[pos + needle.len()..];
    }
    true
}

fn spec_is_owner_marker(chunk: &str) -> bool {
    chunk == "node" || chunk == "discover"
}

fn spec_owner_markers_have_nonempty_aid(chunks: &[&str]) -> bool {
    let tail = &chunks[3..];
    let mut rooted = false;
    let mut idx = 0;
    while idx < tail.len() {
        let chunk = tail[idx];
        if spec_is_owner_marker(chunk) {
            if rooted {
                if idx + 1 != tail.len() {
                    return false;
                }
                idx += 1;
            } else {
                let Some(aid) = tail.get(idx + 1).copied() else {
                    return false;
                };
                if spec_is_owner_marker(aid) {
                    return false;
                }
                rooted = true;
                idx += 2;
            }
        } else {
            idx += 1;
        }
    }
    true
}

/// Independent first-principles ownership rule for `ClusterMember` speaking actions:
/// - Before an explicit `node/<self_aid>` or `discover/<self_aid>` has rooted the key under
///   `self_aid`, every literal `"node"` or `"discover"` chunk MUST be followed by an explicit
///   `<aid>` chunk equal to `self_aid` (bare trailing `.../node` or `.../discover` with no `<aid>`
///   is refused), and no wildcard chunk may stand for `"node"` or `"discover"` followed by another
///   node's AID (in particular `**` is refused, and any single-chunk wildcard matching a marker
///   when followed by a chunk `next` requires `next == self_aid` or `next` itself to be a
///   reserved owner marker validated on the next step).
/// - Once an explicit `node/<self_aid>` or `discover/<self_aid>` has rooted the key under
///   `self_aid`, a trailing leaf `"node"` or `"discover"` segment is allowed (protocols and job
///   queues may be named `"node"` or `"discover"`), whereas any non-leaf `"node"` or `"discover"`
///   still requires the following chunk to equal `self_aid`.
fn spec_cluster_member_speaks_only_for_self(chunks: &[&str], self_aid: &str) -> bool {
    let mut rooted_at_self = false;
    let mut idx = 0;
    while idx < chunks.len() {
        let chunk = chunks[idx];
        let next = chunks.get(idx + 1).copied();
        if spec_is_owner_marker(chunk) {
            match next {
                Some(aid) if aid == self_aid => {
                    rooted_at_self = true;
                    idx += 2;
                    continue;
                }
                None if rooted_at_self => {
                    idx += 1;
                    continue;
                }
                _ => return false,
            }
        } else if !rooted_at_self
            && (spec_chunk_can_match_marker(chunk, "node")
                || spec_chunk_can_match_marker(chunk, "discover"))
        {
            if chunk == "**" {
                return false;
            }
            if let Some(after) = next {
                if after != self_aid && !spec_is_owner_marker(after) {
                    return false;
                }
            }
        }
        idx += 1;
    }
    true
}

/// Complete zero-shared-code reference specification for `BombayLinkAuthorizer::allow_inbound`.
fn spec_allow_inbound(
    peer: Option<&VerifiedLinkIdentity>,
    action: LinkFrameAction,
    raw_key: &str,
) -> bool {
    if !spec_is_valid_canon_keyexpr(raw_key) {
        return false;
    }
    let chunks: Vec<&str> = raw_key.split('/').collect();
    // Unauthenticated (`None`) and `FederatedPointToPoint` peers must NEVER register
    // `DeclareQueryable` on `bombay/v1-ready/*` (which would hijack cluster readiness routing).
    let is_readiness_probe = matches!(action, LinkFrameAction::Query | LinkFrameAction::Reply);
    if is_readiness_probe && spec_within_readiness(&chunks) {
        return true;
    }
    let Some(peer) = peer else {
        return false;
    };
    match peer.link_scope {
        VerifiedLinkScope::ClusterRouter => true,
        VerifiedLinkScope::FederatedPointToPoint => {
            // Federated point-to-point peers may query/answer concrete federated endpoints
            // (never wildcard cluster scans on `bombay/v1/federated/**`).
            matches!(action, LinkFrameAction::Query | LinkFrameAction::Reply)
                && spec_within_federated(&chunks)
                && chunks.len() > 3
                && chunks
                    .iter()
                    .all(|chunk| !chunk.contains('*') && !chunk.contains('$'))
                && spec_owner_markers_have_nonempty_aid(&chunks)
        }
        VerifiedLinkScope::ClusterMember => match action {
            LinkFrameAction::LinkState => false,
            // Reading/observing/querying across the cluster is permitted;
            // every speaking/claiming action (`DeclareQueryable`, `DeclareToken`, `Put`,
            // `Delete`, `Reply`) is restricted to the member's own AID (and on `bombay/v1-ready/*`,
            // strictly to `bombay/v1-ready/<peer.runtime_id>`).
            LinkFrameAction::DeclareSubscriber | LinkFrameAction::Query => true,
            LinkFrameAction::DeclareQueryable
            | LinkFrameAction::DeclareToken
            | LinkFrameAction::Put
            | LinkFrameAction::Delete
            | LinkFrameAction::Reply => {
                let touches_readiness = raw_key.starts_with("bombay/v1-ready")
                    || (chunks.len() == 3
                        && spec_chunk_can_match_marker(chunks[0], "bombay")
                        && spec_chunk_can_match_marker(chunks[1], "v1-ready")
                        && !chunks[2].starts_with('@'));
                if touches_readiness {
                    chunks
                        .iter()
                        .all(|chunk| !chunk.contains('*') && !chunk.contains('$'))
                        && raw_key.strip_prefix("bombay/v1-ready/") == Some(&*peer.runtime_id)
                } else {
                    spec_cluster_member_speaks_only_for_self(&chunks, &peer.node_aid)
                }
            }
        },
    }
}

/// Deterministic xorshift64 PRNG so hostile corpus generation needs zero extra crates
/// and reproduces identically on every run.
struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let idx = (self.next_u64() as usize) % items.len();
        &items[idx]
    }
}

fn generate_hostile_key_corpus() -> Vec<String> {
    let mut keys: Vec<String> = [
        // Sneaky wildcards, DSL edge cases, and invalid expressions from adversarial brief
        "",
        "/",
        "//",
        "bombay//v1",
        "/bombay/v1/mesh/node/B_self",
        "bombay/v1/mesh/node/B_self/",
        "$*",
        "*",
        "**",
        "***",
        "*a",
        "a*",
        "a$*",
        "$*a",
        "a$*$*b",
        "a$*$",
        "a/$/b",
        "bombay/v1/mesh?selector=1",
        "bombay/v1/mesh#fragment",
        "bombay/v1/mesh/**/*",
        "bombay/v1/mesh/**/**",
        "bombay/v1/mesh/*/**",
        "bombay/v1/mesh/$*/B_victim/rpc",
        "bombay/v1/mesh/B_$*/rpc",
        "bombay/v1/mesh/node/B_$*/rpc",
        "bombay/v1/mesh/node/B_self$*/rpc",
        "bombay/v1/mesh/no$*de/B_victim/rpc",
        "bombay/v1/mesh/no$*de/B_self/rpc",
        "bombay/v1/mesh/no$*de/B_self/**",
        "bombay/v1/mesh/$*de/B_victim/rpc",
        "bombay/v1/mesh/n$*o$*e/B_victim/rpc",
        "bombay/v1/mesh/d$*s$*r/B_victim",
        "bombay/v1/mesh/disc$*/B_victim",
        "bombay/v1/mesh/disc$*/B_self",
        "bombay/v1/mesh/**/discover/B_victim",
        "bombay/v1/mesh/**/discover/B_self",
        "bombay/v1/mesh/**/node/B_victim/rpc",
        "bombay/v1/mesh/**/node/B_self/rpc",
        // Trailing bare owner markers vs owned protocol/job-queue leaf segments (`node` / `discover`)
        "node",
        "discover",
        "bombay/v1/mesh/discover",
        "bombay/v1/mesh/node",
        "bombay/v1/*/discover",
        "bombay/v1/*/node",
        "bombay/v1/mesh/*/B_self/discover",
        "bombay/v1/mesh/no$*de/B_self/discover",
        "bombay/v1/mesh/node/B_self/discover",
        "bombay/v1/mesh/node/B_self/node",
        "bombay/v1/mesh/node/B_self/rt/discover",
        "bombay/v1/mesh/node/B_self/job/discover",
        "bombay/v1/mesh/node/B_self/job/node",
        "bombay/v1/mesh/discover/B_self/node",
        "bombay/v1/mesh/discover/B_self/discover",
        "bombay/v1/mesh/node/B_victim/discover",
        "bombay/v1/federated/node",
        "bombay/v1/federated/discover",
        "bombay/v1/federated/node/discover",
        "bombay/v1/federated/discover/node",
        "bombay/v1/federated/svc/node",
        "bombay/v1/federated/svc/discover",
        "bombay/v1/federated/node/B_self/discover",
        "bombay/v1/federated/discover/B_self/discover",
        "bombay/v1/federated/node/B_victim/node",
        "bombay/v1/federated/discover/B_victim/node",
        "bombay/v1/federated/node/B_self/discover/B_victim",
        "bombay/v1/mesh/node/B_self/discover/B_victim",
        "bombay/v1/mesh/discover/B_self/node/B_victim",
        // Path-traversal lookalikes & readiness boundaries
        "bombay/v1-ready",
        "bombay/v1-ready/*",
        "bombay/v1-ready/**",
        "bombay/v1-ready/B_self",
        "bombay/v1-ready/B_victim",
        "bombay/v1-ready/rt-B_self",
        "bombay/v1-ready/rt-B_other",
        "bombay/v1-r$*/rt-B_self",
        "bombay/v1-r$*/rt-B_other",
        "*/v1-ready/rt-B_self",
        "bombay/v1-ready/B_$*",
        "bombay/v1-ready/@B_self",
        "bombay/v1-ready/B_self/extra",
        "bombay/v1-ready/node",
        "bombay/v1-ready/discover",
        "bombay/v1-ready/B_a/../../mesh/node/B_b",
        "bombay/v1-ready/B_self/../../mesh/node/B_victim",
        "bombay/*/B_self",
        // Federated boundaries & verbatim `@` chunks
        "bombay/v1/federated",
        "bombay/v1/federated/*",
        "bombay/v1/federated/**",
        "bombay/v1/federated/svc",
        "bombay/v1/federated/node/B_victim/svc",
        "bombay/v1/federated/node/B_self/svc",
        "bombay/v1/federated/**/node/B_victim",
        "bombay/v1/federated/@verbatim/svc",
        "bombay/v1/federated/node/@B_victim/svc",
        "bombay/v1/federated$*/svc",
        "bombay/v1/**",
        // Verbatim `@node` / `@discover` vs real markers & valid self/topic paths
        "bombay/v1/mesh/@node/B_victim/rpc",
        "bombay/v1/mesh/@discover/B_victim",
        "bombay/v1/mesh/nodes/B_victim",
        "bombay/v1/mesh/discovery/B_victim",
        "bombay/v1/mesh/topic/news",
        "bombay/v1/mesh/topic/*",
        "bombay/v1/mesh/node/B_self/counter",
        "bombay/v1/mesh/node/B_self/**",
        "bombay/v1/mesh/node/B_self/*/rpc",
        "bombay/v1/mesh/discover/B_self",
        "bombay/v1/mesh/discover/B_self/rt",
        "bombay/v1/*/node/B_self/counter",
        "bombay/v1/mesh/*/B_self",
        "bombay/v1/mesh/node/B_victim/alive",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    // Deterministic combinatoric & PRNG-sampled multi-chunk expressions
    let atoms = [
        "bombay",
        "v1",
        "v1-ready",
        "mesh",
        "federated",
        "topic",
        "node",
        "discover",
        "no$*de",
        "disc$*",
        "$*er",
        "*",
        "**",
        "B_self",
        "B_victim",
        "B_$*",
        "@node",
        "@B_self",
        "..",
        "rpc",
        "$*",
        "bad?key",
    ];

    // All 2-chunk combinations from core atoms
    let core = [
        "node", "discover", "no$*de", "*", "**", "B_self", "B_victim", "topic", "@node",
    ];
    for a in core {
        for b in core {
            keys.push(format!("bombay/v1/mesh/{a}/{b}"));
        }
    }

    // Seeded random 1..=6 chunk hostile paths
    let mut rng = XorShift64::new(0xB04B_A728_C1C1_EB01);
    for _ in 0..250 {
        let depth = 1 + (rng.next_u64() as usize % 6);
        let mut built = String::new();
        for d in 0..depth {
            if d > 0 {
                built.push('/');
            }
            built.push_str(rng.pick(&atoms));
        }
        keys.push(built);
    }

    let mut seen = HashSet::new();
    keys.retain(|k| seen.insert(k.clone()));
    keys
}

#[test]
fn independent_keyexpr_grammar_oracle_matches_zenoh_parser() {
    let corpus = generate_hostile_key_corpus();
    assert!(
        corpus.len() >= 250,
        "expected rich hostile key corpus, got {}",
        corpus.len()
    );

    let readiness = keyexpr::new("bombay/v1-ready/*").unwrap();
    let federated_space = keyexpr::new("bombay/v1/federated/**").unwrap();
    let node_marker = keyexpr::new("node").unwrap();
    let discover_marker = keyexpr::new("discover").unwrap();

    for raw in &corpus {
        let zenoh_parsed = keyexpr::new(raw.as_str());
        assert_eq!(
            spec_is_valid_canon_keyexpr(raw),
            zenoh_parsed.is_ok(),
            "independent keyexpr validity diverged on {raw:?}"
        );
        if let Ok(ke) = zenoh_parsed {
            let chunks: Vec<&str> = raw.split('/').collect();
            assert_eq!(
                spec_within_readiness(&chunks),
                readiness.includes(ke),
                "independent readiness inclusion diverged on {raw:?}"
            );
            assert_eq!(
                spec_within_federated(&chunks),
                federated_space.includes(ke),
                "independent federated inclusion diverged on {raw:?}"
            );
            for chunk in chunks {
                let kc = keyexpr::new(chunk).unwrap();
                assert_eq!(
                    spec_chunk_can_match_marker(chunk, "node"),
                    kc.intersects(node_marker),
                    "independent node marker intersection diverged on chunk {chunk:?}"
                );
                assert_eq!(
                    spec_chunk_can_match_marker(chunk, "discover"),
                    kc.intersects(discover_marker),
                    "independent discover marker intersection diverged on chunk {chunk:?}"
                );
            }
        }
    }
}

#[test]
fn authorizer_enforces_unauthenticated_federated_and_wildcard_boundaries() {
    // Exercises non-witnessed valid/refused boundaries for targeted mutation coverage.
    for action in [LinkFrameAction::Query, LinkFrameAction::Reply] {
        assert!(BombayLinkAuthorizer.allow_inbound(None, action, "bombay/v1-ready/B_probe"));
        assert!(BombayLinkAuthorizer.allow_inbound(None, action, "bombay/v1-ready/*"));
    }
    for action in [
        LinkFrameAction::DeclareSubscriber,
        LinkFrameAction::DeclareToken,
        LinkFrameAction::Put,
        LinkFrameAction::Delete,
    ] {
        assert!(!BombayLinkAuthorizer.allow_inbound(None, action, "bombay/v1-ready/B_probe"));
        assert!(!BombayLinkAuthorizer.allow_inbound(None, action, "bombay/v1-ready/*"));
    }
    for action in ALL_ACTIONS {
        for refused_none in [
            "",
            "bombay//v1",
            "bombay/v1-ready",
            "bombay/v1-ready/**",
            "bombay/v1-ready/@B_probe",
            "bombay/v1/federated/svc",
            "bombay/v1/mesh/topic/news",
        ] {
            assert!(
                !BombayLinkAuthorizer.allow_inbound(None, action, refused_none),
                "None peer must be refused {action:?} on {refused_none:?}"
            );
        }
    }

    let guest = federated("B_guest");
    for action in ALL_ACTIONS {
        let can_query_fed = matches!(action, LinkFrameAction::Query | LinkFrameAction::Reply);
        for valid_fed in [
            "bombay/v1/federated/svc",
            "bombay/v1/federated/node/B_host/discover",
            "bombay/v1/federated/discover/B_host/discover",
            "bombay/v1/federated/node/B_host/node",
            "bombay/v1/federated/discover/B_host/node",
        ] {
            assert_eq!(
                BombayLinkAuthorizer.allow_inbound(Some(&guest), action, valid_fed),
                can_query_fed,
                "Federated peer {action:?} on {valid_fed}"
            );
        }
        for outside_fed in [
            "bombay/v1/federated",
            "bombay/v1/federated/node",
            "bombay/v1/federated/discover",
            "bombay/v1/federated/node/discover",
            "bombay/v1/federated/svc/node",
            "bombay/v1/federated/node/B_host/discover/B_other",
            "bombay/v1/federated/@secret/svc",
            "bombay/v1/mesh/node/B_guest/svc",
            "bombay/v1/**",
            "**",
        ] {
            assert!(
                !BombayLinkAuthorizer.allow_inbound(Some(&guest), action, outside_fed),
                "Federated peer must be refused {action:?} on {outside_fed:?}"
            );
        }
    }

    let router = cluster_router("B_router");
    for action in ALL_ACTIONS {
        assert!(BombayLinkAuthorizer.allow_inbound(
            Some(&router),
            action,
            "bombay/v1/mesh/node/B_any/svc"
        ));
        assert!(!BombayLinkAuthorizer.allow_inbound(Some(&router), action, "bombay//bad"));
    }

    let member = cluster_member("B_self");
    for valid_owned in [
        "bombay/v1/mesh/node/B_self/counter",
        "bombay/v1/mesh/node/B_self/**",
        "bombay/v1/mesh/discover/B_self",
        "bombay/v1/*/node/B_self/counter",
        "bombay/v1/mesh/*/B_self",
        "bombay/v1/mesh/no$*de/B_self/counter",
        "bombay/v1/mesh/@node/B_other/counter",
        "bombay/v1/mesh/topic/*",
    ] {
        for action in [
            LinkFrameAction::DeclareQueryable,
            LinkFrameAction::Put,
            LinkFrameAction::Delete,
            LinkFrameAction::DeclareSubscriber,
            LinkFrameAction::Query,
        ] {
            assert!(
                BombayLinkAuthorizer.allow_inbound(Some(&member), action, valid_owned),
                "ClusterMember B_self expected allowed {action:?} on {valid_owned:?}"
            );
        }
    }
    for foreign_or_ambiguous in [
        "bombay/v1/mesh/node/B_other/counter",
        "bombay/v1/mesh/discover/B_other",
        "bombay/v1/mesh/node/B_self/discover/B_other",
        "bombay/v1/mesh/node/*/counter",
        "bombay/v1/mesh/node/**",
        "bombay/v1/mesh/**",
        "bombay/v1/mesh/**/node/B_self/counter",
        "bombay/v1/mesh/*/B_other/counter",
        "bombay/v1/mesh/no$*de/B_other/counter",
        "bombay/v1/mesh/*/B_self/**",
        "bombay/v1/mesh/*/*/counter",
        "**",
    ] {
        for action in [
            LinkFrameAction::DeclareQueryable,
            LinkFrameAction::Put,
            LinkFrameAction::Delete,
        ] {
            assert!(
                !BombayLinkAuthorizer.allow_inbound(Some(&member), action, foreign_or_ambiguous),
                "ClusterMember B_self must be refused {action:?} on {foreign_or_ambiguous:?}"
            );
        }
        for read_action in [LinkFrameAction::DeclareSubscriber, LinkFrameAction::Query] {
            assert!(BombayLinkAuthorizer.allow_inbound(
                Some(&member),
                read_action,
                foreign_or_ambiguous
            ));
        }
    }
}

#[test]
fn red_witness_authorizer_exhaustive_hostile_combinatoric_oracle() {
    let peers: [Option<VerifiedLinkIdentity>; 5] = [
        None,
        Some(cluster_member("B_self")),
        Some(cluster_member("B_other")),
        Some(cluster_router("B_router")),
        Some(federated("B_guest")),
    ];
    let corpus = generate_hostile_key_corpus();

    let mut combinations = 0usize;
    let mut mismatches = Vec::new();

    for peer in &peers {
        for action in ALL_ACTIONS {
            for key in &corpus {
                combinations += 1;
                let expected = spec_allow_inbound(peer.as_ref(), action, key);
                let actual = BombayLinkAuthorizer.allow_inbound(peer.as_ref(), action, key);
                if actual != expected {
                    mismatches.push(format!(
                        "peer={:?} action={action:?} key={key:?}: expected {expected}, got {actual}",
                        peer.as_ref().map(|p| (&p.node_aid, p.link_scope))
                    ));
                }
            }
        }
    }

    assert!(
        combinations >= 5_000,
        "expected >= 5,000 hostile authorizer combinations, ran {combinations}"
    );
    assert!(
        mismatches.is_empty(),
        "BombayLinkAuthorizer violated independent reference model in {}/{combinations} cases (first 15):\n{}",
        mismatches.len(),
        mismatches
            .iter()
            .take(15)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn red_witness_authorizer_rejects_trailing_bare_node_and_discover_markers() {
    let member = cluster_member("B_peer_a");
    for owned_protocol_or_queue in [
        "bombay/v1/mesh/node/B_peer_a/discover",
        "bombay/v1/mesh/node/B_peer_a/node",
        "bombay/v1/mesh/node/B_peer_a/rt/discover",
        "bombay/v1/mesh/node/B_peer_a/job/discover",
        "bombay/v1/mesh/node/B_peer_a/job/node",
        "bombay/v1/mesh/discover/B_peer_a/node",
    ] {
        for action in ALL_ACTIONS {
            assert_eq!(
                BombayLinkAuthorizer.allow_inbound(Some(&member), action, owned_protocol_or_queue),
                action != LinkFrameAction::LinkState,
                "ClusterMember B_peer_a unexpected verdict for {action:?} on owned route {owned_protocol_or_queue:?}"
            );
        }
    }
    for bare_marker_key in [
        "node",
        "discover",
        "bombay/v1/mesh/node",
        "bombay/v1/mesh/discover",
        "bombay/v1/*/node",
        "bombay/v1/*/discover",
        "bombay/v1/mesh/*/B_peer_a/discover",
        "bombay/v1/mesh/no$*de/B_peer_a/discover",
        "bombay/v1/mesh/node/B_peer_b/discover",
        "bombay/v1/mesh/node/B_peer_a/discover/B_peer_b",
    ] {
        for action in [
            LinkFrameAction::DeclareQueryable,
            LinkFrameAction::DeclareToken,
            LinkFrameAction::Put,
            LinkFrameAction::Delete,
            LinkFrameAction::Reply,
        ] {
            assert!(
                !BombayLinkAuthorizer.allow_inbound(Some(&member), action, bare_marker_key),
                "ClusterMember B_peer_a must not perform {action:?} on bare or foreign owner marker {bare_marker_key:?}"
            );
        }
    }
}

#[test]
fn red_witness_authorizer_rejects_cluster_member_foreign_liveliness_token() {
    let member = cluster_member("B_peer_a");
    assert!(BombayLinkAuthorizer.allow_inbound(
        Some(&member),
        LinkFrameAction::DeclareToken,
        "bombay/v1/mesh/node/B_peer_a/alive"
    ));
    for foreign_or_wild in [
        "bombay/v1/mesh/node/B_peer_b/alive",
        "bombay/v1/mesh/discover/B_peer_b",
        "bombay/v1/mesh/node/*/alive",
        "bombay/v1/mesh/no$*de/B_peer_b/alive",
        "bombay/v1/mesh/**",
        "bombay/v1/mesh/discover",
    ] {
        assert!(
            !BombayLinkAuthorizer.allow_inbound(
                Some(&member),
                LinkFrameAction::DeclareToken,
                foreign_or_wild,
            ),
            "ClusterMember B_peer_a must not declare liveliness token on {foreign_or_wild:?}"
        );
    }
}

#[test]
fn red_witness_authorizer_rejects_cluster_member_foreign_query_reply() {
    let member = cluster_member("B_peer_a");
    assert!(BombayLinkAuthorizer.allow_inbound(
        Some(&member),
        LinkFrameAction::Reply,
        "bombay/v1/mesh/node/B_peer_a/svc"
    ));
    assert!(BombayLinkAuthorizer.allow_inbound(
        Some(&member),
        LinkFrameAction::Reply,
        "bombay/v1-ready/B_peer_a"
    ));
    for spoofed_reply_key in [
        "bombay/v1/mesh/node/B_victim/svc",
        "bombay/v1/mesh/discover/B_victim",
        "bombay/v1/mesh/no$*de/B_victim/svc",
        "bombay/v1/mesh/node/*/svc",
        "bombay/v1/mesh/discover",
        "bombay/v1/mesh/node",
    ] {
        assert!(
            !BombayLinkAuthorizer.allow_inbound(
                Some(&member),
                LinkFrameAction::Reply,
                spoofed_reply_key,
            ),
            "ClusterMember B_peer_a must not forge Reply sample on {spoofed_reply_key:?}"
        );
    }
}

// ============================================================================
// Part 2: Live Multi-Session Routing Probes (Router + 2 Clients over TLS 1.3)
// ============================================================================

fn session_config(mode: &str, listen: &[String], connect: &[String]) -> Config {
    let mut config = Config::default();
    for (path, value) in [
        ("mode", format!("{mode:?}")),
        ("listen/endpoints", format!("{listen:?}")),
        ("connect/endpoints", format!("{connect:?}")),
        ("connect/timeout_ms", "4000".to_owned()),
        ("connect/exit_on_failure", "true".to_owned()),
        ("scouting/multicast/enabled", "false".to_owned()),
        ("scouting/gossip/enabled", "false".to_owned()),
    ] {
        config.insert_json5(path, &value).unwrap();
    }
    config
}

async fn open_authorizing_router(authorizer: Arc<dyn LinkFrameAuthorizer>) -> Session {
    zenoh::open(session_config(
        "router",
        &["tls/127.0.0.1:0".to_owned()],
        &[],
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_router(ROUTER_AID),
        Trust::AnyCarrier,
    ))
    .with_link_authorizer(authorizer)
    .await
    .unwrap()
}

async fn open_cluster_client(router: &Session, node_aid: &str) -> Session {
    let endpoints = [router.bound_locators()[0].to_string()];
    zenoh::open(session_config("client", &[], &endpoints))
        .with_programmatic_tls(programmatic_tls(
            &cluster_member(node_aid),
            Trust::nodes([ROUTER_AID]),
        ))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap()
}

async fn collect_replies(session: &Session, selector: &str) -> Vec<(String, SampleKind, String)> {
    let replies = session.get(selector).timeout(IO_TIMEOUT).await.unwrap();
    let mut out = Vec::new();
    while let Ok(reply) = replies.recv_async().await {
        if let Ok(sample) = reply.into_result() {
            let payload = sample
                .payload()
                .try_to_string()
                .unwrap_or_default()
                .into_owned();
            out.push((
                sample.key_expr().as_str().to_owned(),
                sample.kind(),
                payload,
            ));
        }
    }
    out
}

async fn wait_until_served(session: &Session, selector: &str) -> Vec<(String, SampleKind, String)> {
    timeout(IO_TIMEOUT, async {
        loop {
            let got = collect_replies(session, selector).await;
            if !got.is_empty() {
                return got;
            }
            sleep(SHORT_POLL).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("query {selector:?} was never served"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_live_cluster_member_cannot_put_or_serve_bare_owner_markers() {
    let router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let peer_a = open_cluster_client(&router, "B_peer_a").await;
    let peer_b = open_cluster_client(&router, "B_peer_b").await;

    let discover_sub = peer_b
        .declare_subscriber("bombay/v1/mesh/discover/**")
        .await
        .unwrap();
    let node_sub = peer_b
        .declare_subscriber("bombay/v1/mesh/node/**")
        .await
        .unwrap();

    // Ensure subscriptions have propagated to the router before peer_a transmits.
    let pub_probe = peer_a
        .declare_publisher("bombay/v1/mesh/discover/B_peer_a")
        .await
        .unwrap();
    let sub_ready = pub_probe.matching_listener().await.unwrap();
    timeout(IO_TIMEOUT, async {
        while !sub_ready.recv_async().await.unwrap().matching() {}
    })
    .await
    .unwrap();

    // Hostile declarations & publications on bare trailing `.../discover` and `.../node`
    peer_a
        .declare_queryable("bombay/v1/mesh/discover")
        .callback(|q: Query| {
            q.reply("bombay/v1/mesh/discover", "hijacked_bare_discover")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();
    peer_a
        .declare_queryable("bombay/v1/mesh/node")
        .callback(|q: Query| {
            q.reply("bombay/v1/mesh/node", "hijacked_bare_node")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();
    // Ordered sentinel queryable owned legitimately by B_peer_a
    peer_a
        .declare_queryable("bombay/v1/mesh/node/B_peer_a/svc")
        .callback(|q: Query| {
            q.reply("bombay/v1/mesh/node/B_peer_a/svc", "legit_a_svc")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();

    // Wait for the ordered sentinel declaration so earlier hostile declarations were already judged.
    let sentinel = wait_until_served(&peer_b, "bombay/v1/mesh/node/B_peer_a/svc").await;
    assert_eq!(
        sentinel,
        vec![(
            "bombay/v1/mesh/node/B_peer_a/svc".to_owned(),
            SampleKind::Put,
            "legit_a_svc".to_owned()
        )]
    );

    // Hostile bare-marker Put/Delete frames followed by valid B_peer_a sentinels
    peer_a
        .put("bombay/v1/mesh/discover", "poison_bare_discover")
        .await
        .unwrap();
    peer_a.delete("bombay/v1/mesh/discover").await.unwrap();
    peer_a
        .put("bombay/v1/mesh/node", "poison_bare_node")
        .await
        .unwrap();
    peer_a
        .put("bombay/v1/mesh/discover/B_peer_a", "valid_discover_a")
        .await
        .unwrap();
    peer_a
        .put("bombay/v1/mesh/node/B_peer_a/state", "valid_node_a")
        .await
        .unwrap();

    let first_discover = timeout(IO_TIMEOUT, discover_sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    let first_node = timeout(IO_TIMEOUT, node_sub.recv_async())
        .await
        .unwrap()
        .unwrap();

    let discover_queries = collect_replies(&peer_b, "bombay/v1/mesh/discover/**").await;
    let node_queries = collect_replies(&peer_b, "bombay/v1/mesh/node/**").await;

    for session in [peer_a, peer_b, router] {
        session.close().await.unwrap();
    }

    assert_eq!(
        first_discover.key_expr().as_str(),
        "bombay/v1/mesh/discover/B_peer_a",
        "bare Put on bombay/v1/mesh/discover leaked through router to subscriber"
    );
    assert_eq!(
        first_node.key_expr().as_str(),
        "bombay/v1/mesh/node/B_peer_a/state",
        "bare Put on bombay/v1/mesh/node leaked through router to subscriber"
    );
    assert!(
        discover_queries.is_empty(),
        "bare DeclareQueryable on bombay/v1/mesh/discover served replies: {discover_queries:?}"
    );
    assert_eq!(
        node_queries,
        vec![(
            "bombay/v1/mesh/node/B_peer_a/svc".to_owned(),
            SampleKind::Put,
            "legit_a_svc".to_owned()
        )],
        "bare DeclareQueryable on bombay/v1/mesh/node served replies: {node_queries:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_live_cluster_member_cannot_spoof_foreign_liveliness_token() {
    let router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let peer_a = open_cluster_client(&router, "B_peer_a").await;
    let peer_b = open_cluster_client(&router, "B_peer_b").await;

    let liveliness_sub = peer_b
        .liveliness()
        .declare_subscriber("bombay/v1/mesh/**")
        .await
        .unwrap();

    // Ensure peer_b's liveliness subscriber interest has reached the router (and drain the
    // uniquely numbered router readiness fence over the FIFO TLS link) before peer_a declares tokens.
    timeout(IO_TIMEOUT, async {
        let mut attempt = 0usize;
        loop {
            let fence_key = format!("bombay/v1/mesh/node/B_router/sub_ready_{attempt}");
            attempt += 1;
            let fence = router.liveliness().declare_token(&fence_key).await.unwrap();
            let got_put = timeout(Duration::from_millis(50), async {
                loop {
                    let evt = liveliness_sub.recv_async().await.unwrap();
                    if evt.key_expr().as_str() == fence_key && evt.kind() == SampleKind::Put {
                        break;
                    }
                }
            })
            .await
            .is_ok();
            fence.undeclare().await.unwrap();
            if got_put {
                loop {
                    let evt = liveliness_sub.recv_async().await.unwrap();
                    if evt.key_expr().as_str() == fence_key && evt.kind() == SampleKind::Delete {
                        break;
                    }
                }
                break;
            }
        }
    })
    .await
    .expect("peer_b liveliness subscriber interest never reached router");

    // B_peer_a tries to forge liveliness tokens for B_peer_b and bare `discover`,
    // then declares its own legitimate liveliness token as an ordered fence.
    let _forged_node = peer_a
        .liveliness()
        .declare_token("bombay/v1/mesh/node/B_peer_b/alive")
        .await
        .unwrap();
    let _forged_discover = peer_a
        .liveliness()
        .declare_token("bombay/v1/mesh/discover/B_peer_b")
        .await
        .unwrap();
    let _forged_bare = peer_a
        .liveliness()
        .declare_token("bombay/v1/mesh/discover")
        .await
        .unwrap();
    let _legit_a = peer_a
        .liveliness()
        .declare_token("bombay/v1/mesh/node/B_peer_a/alive")
        .await
        .unwrap();

    let observed_sub = timeout(IO_TIMEOUT, liveliness_sub.recv_async())
        .await
        .unwrap()
        .unwrap();

    let queried = peer_b
        .liveliness()
        .get("bombay/v1/mesh/**")
        .timeout(IO_TIMEOUT)
        .await
        .unwrap();
    let mut live_tokens = Vec::new();
    while let Ok(reply) = queried.recv_async().await {
        if let Ok(sample) = reply.into_result() {
            live_tokens.push(sample.key_expr().as_str().to_owned());
        }
    }
    live_tokens.sort();

    for session in [peer_a, peer_b, router] {
        session.close().await.unwrap();
    }

    assert_eq!(
        observed_sub.key_expr().as_str(),
        "bombay/v1/mesh/node/B_peer_a/alive",
        "B_peer_a spoofed another node's liveliness token over live router"
    );
    assert_eq!(
        live_tokens,
        vec!["bombay/v1/mesh/node/B_peer_a/alive".to_owned()],
        "forged liveliness tokens entered router tables: {live_tokens:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_live_cluster_member_cannot_spoof_foreign_reply_sample() {
    let router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let peer_a = open_cluster_client(&router, "B_peer_a").await;
    let peer_b = open_cluster_client(&router, "B_peer_b").await;

    // Vector 1: B_peer_a registers a legitimate queryable under its own AID, but when a
    // cluster-wide wildcard query (`bombay/v1/mesh/node/**`) arrives, it replies with
    // samples forged under `B_peer_b`'s AID and bare `bombay/v1/mesh/node`.
    peer_a
        .declare_queryable("bombay/v1/mesh/node/B_peer_a/svc")
        .callback(|query: Query| {
            let _ = query
                .reply("bombay/v1/mesh/node/B_peer_b/svc", "forged_for_b")
                .wait();
            let _ = query.reply_del("bombay/v1/mesh/node/B_peer_b/svc").wait();
            let _ = query
                .reply("bombay/v1/mesh/node", "forged_bare_node")
                .wait();
            query
                .reply("bombay/v1/mesh/node/B_peer_a/svc", "authentic_from_a")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();

    // Vector 2: B_peer_a registers a shared topic queryable, and when queried with
    // `ReplyKeyExpr::Any`, forges a reply on `bombay/v1/mesh/node/B_peer_b/secret`.
    peer_a
        .declare_queryable("bombay/v1/mesh/topic/search")
        .callback(|query: Query| {
            let _ = query
                .reply("bombay/v1/mesh/node/B_peer_b/secret", "forged_anyke_b")
                .wait();
            query
                .reply("bombay/v1/mesh/node/B_peer_a/secret", "authentic_anyke_a")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();

    // Wait for both queryables to reach the router
    let _ = wait_until_served(&peer_b, "bombay/v1/mesh/node/B_peer_a/svc").await;
    let wildcard_replies = collect_replies(&peer_b, "bombay/v1/mesh/node/**").await;

    let anyke_channel = timeout(IO_TIMEOUT, async {
        loop {
            let replies = peer_b
                .get("bombay/v1/mesh/topic/search")
                .accept_replies(ReplyKeyExpr::Any)
                .consolidation(zenoh::query::ConsolidationMode::None)
                .timeout(IO_TIMEOUT)
                .await
                .unwrap();
            let mut got = Vec::new();
            while let Ok(reply) = replies.recv_async().await {
                if let Ok(sample) = reply.into_result() {
                    got.push((
                        sample.key_expr().as_str().to_owned(),
                        sample.payload().try_to_string().unwrap().into_owned(),
                    ));
                }
            }
            if !got.is_empty() {
                return got;
            }
            sleep(SHORT_POLL).await;
        }
    })
    .await
    .unwrap();

    for session in [peer_a, peer_b, router] {
        session.close().await.unwrap();
    }

    assert_eq!(
        wildcard_replies,
        vec![(
            "bombay/v1/mesh/node/B_peer_a/svc".to_owned(),
            SampleKind::Put,
            "authentic_from_a".to_owned()
        )],
        "ClusterMember B_peer_a forged Reply samples for B_peer_b on wildcard query: {wildcard_replies:?}"
    );
    assert_eq!(
        anyke_channel,
        vec![(
            "bombay/v1/mesh/node/B_peer_a/secret".to_owned(),
            "authentic_anyke_a".to_owned()
        )],
        "ClusterMember B_peer_a forged Reply sample for B_peer_b via ReplyKeyExpr::Any: {anyke_channel:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_authorizer_revocation_blocks_predeclared_keyexpr_publisher_without_caching() {
    #[derive(Clone)]
    struct RevocableAuthorizer {
        revoked: Arc<AtomicBool>,
    }

    impl LinkFrameAuthorizer for RevocableAuthorizer {
        fn allow_inbound(
            &self,
            peer: Option<&VerifiedLinkIdentity>,
            action: LinkFrameAction,
            key_expr: &str,
        ) -> bool {
            if self.revoked.load(Ordering::SeqCst)
                && peer.is_some_and(|p| &*p.node_aid == "B_peer_a")
            {
                return false;
            }
            BombayLinkAuthorizer.allow_inbound(peer, action, key_expr)
        }
    }

    let revoked = Arc::new(AtomicBool::new(false));
    let router = open_authorizing_router(Arc::new(RevocableAuthorizer {
        revoked: Arc::clone(&revoked),
    }))
    .await;
    let peer_a = open_cluster_client(&router, "B_peer_a").await;
    let peer_b = open_cluster_client(&router, "B_peer_b").await;

    let sub = router
        .declare_subscriber("bombay/v1/mesh/node/*/stream")
        .await
        .unwrap();

    // Pre-declare key expression and publisher while B_peer_a is still authorized (wire expr_id mapping).
    let declared_ke = peer_a
        .declare_keyexpr("bombay/v1/mesh/node/B_peer_a/stream")
        .await
        .unwrap();
    let pub_a = peer_a.declare_publisher(declared_ke).await.unwrap();
    let match_a = pub_a.matching_listener().await.unwrap();
    timeout(IO_TIMEOUT, async {
        while !match_a.recv_async().await.unwrap().matching() {}
    })
    .await
    .unwrap();

    pub_a.put("before_revocation").await.unwrap();
    let first = timeout(IO_TIMEOUT, sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first.payload().try_to_string().unwrap(),
        "before_revocation"
    );

    // Flip revocation live in RAM: cached wire expr_id frames from B_peer_a must now be dropped.
    revoked.store(true, Ordering::SeqCst);
    pub_a.put("after_revocation_must_drop").await.unwrap();
    peer_b
        .put(
            "bombay/v1/mesh/node/B_peer_b/stream",
            "peer_b_still_allowed",
        )
        .await
        .unwrap();

    let next = timeout(IO_TIMEOUT, sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        next.key_expr().as_str(),
        "bombay/v1/mesh/node/B_peer_b/stream",
        "revoked peer's pre-declared wire KeyExpr bypassed LinkAuthorizerInterceptor cache!"
    );

    for session in [peer_a, peer_b, router] {
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undeclarations_are_enforced_across_client_and_router_links() {
    #[derive(Clone)]
    struct FreezeUndeclareAuthorizer {
        block_undeclare_peer: Arc<AtomicBool>,
    }

    impl LinkFrameAuthorizer for FreezeUndeclareAuthorizer {
        fn allow_inbound(
            &self,
            peer: Option<&VerifiedLinkIdentity>,
            action: LinkFrameAction,
            key_expr: &str,
        ) -> bool {
            if self.block_undeclare_peer.load(Ordering::SeqCst)
                && peer.is_some_and(|p| &*p.node_aid == "B_peer_router")
            {
                return false;
            }
            BombayLinkAuthorizer.allow_inbound(peer, action, key_expr)
        }
    }

    let block_undeclare = Arc::new(AtomicBool::new(false));
    let router = open_authorizing_router(Arc::new(FreezeUndeclareAuthorizer {
        block_undeclare_peer: Arc::clone(&block_undeclare),
    }))
    .await;
    let client_a = open_cluster_client(&router, "B_peer_a").await;

    // 1. Authorized undeclaration of a liveliness token and queryable must propagate (`allows_undeclare == true`).
    let liveliness_sub = router
        .liveliness()
        .declare_subscriber("bombay/v1/mesh/node/B_peer_a/*")
        .await
        .unwrap();
    let token = client_a
        .liveliness()
        .declare_token("bombay/v1/mesh/node/B_peer_a/live")
        .await
        .unwrap();
    let put_evt = timeout(IO_TIMEOUT, liveliness_sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(put_evt.kind(), SampleKind::Put);

    token.undeclare().await.unwrap();
    let del_evt = timeout(IO_TIMEOUT, liveliness_sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(del_evt.kind(), SampleKind::Delete);

    // 2. Router-to-router undeclaration carries an explicit `ext_wire_expr` key expression:
    // when the authorizer refuses that peer after declaration, `allows_undeclare` must refuse
    // the keyed `UndeclareToken` frame (`allows_undeclare == false`).
    let endpoints = [router.bound_locators()[0].to_string()];
    let neighbour_router = zenoh::open(session_config("router", &[], &endpoints))
        .with_programmatic_tls(programmatic_tls(
            &cluster_router("B_peer_router"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await
        .unwrap();

    let router_sub = router
        .liveliness()
        .declare_subscriber("bombay/v1/mesh/node/B_peer_router/*")
        .await
        .unwrap();
    let neighbour_token = neighbour_router
        .liveliness()
        .declare_token("bombay/v1/mesh/node/B_peer_router/live")
        .await
        .unwrap();
    let neighbour_put = timeout(IO_TIMEOUT, router_sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(neighbour_put.kind(), SampleKind::Put);

    block_undeclare.store(true, Ordering::SeqCst);
    neighbour_token.undeclare().await.unwrap();
    assert!(
        timeout(Duration::from_millis(250), router_sub.recv_async())
            .await
            .is_err(),
        "refused keyed UndeclareToken from revoked router peer must be dropped by allows_undeclare"
    );

    for session in [neighbour_router, client_a, router] {
        session.close().await.unwrap();
    }
}

// ============================================================================
// Part 3: Hostile TLS 1.3 & Transport Lifecycle Attacks
// ============================================================================

/// Builds a valid RFC 5246 TLS 1.2 `ClientHello` record offering maximum version TLS 1.2 (`0x0303`)
/// with no `supported_versions` TLS 1.3 extension.
fn craft_tls12_client_hello() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // client_version = TLS 1.2
    body.extend_from_slice(&[0x42; 32]); // 32-byte random
    body.push(0x00); // session_id len = 0
    body.extend_from_slice(&[
        0x00, 0x04, // cipher_suites byte length = 4
        0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    ]);
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods = [null]
    body.extend_from_slice(&[0x00, 0x00]); // extensions len = 0 (no TLS 1.3 supported_versions)

    let hs_len = body.len();
    let mut handshake = Vec::with_capacity(4 + hs_len);
    handshake.push(0x01); // HandshakeType::ClientHello
    handshake.push(((hs_len >> 16) & 0xff) as u8);
    handshake.push(((hs_len >> 8) & 0xff) as u8);
    handshake.push((hs_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let rec_len = handshake.len();
    let mut record = Vec::with_capacity(5 + rec_len);
    record.extend_from_slice(&[
        0x16, // ContentType::Handshake
        0x03,
        0x01, // legacy_record_version = TLS 1.0
        ((rec_len >> 8) & 0xff) as u8,
        (rec_len & 0xff) as u8,
    ]);
    record.extend_from_slice(&handshake);
    record
}

async fn peer_identities(session: &Session) -> Vec<Option<VerifiedLinkIdentity>> {
    session
        .info()
        .links()
        .await
        .map(|link| link.keri_identity().cloned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_raw_tcp_tls12_garbage_and_stalled_handshakes_release_all_connection_permits() {
    let mut router_cfg = session_config(
        "router",
        &["tls/127.0.0.1:0#tls_handshake_timeout_ms=200".to_owned()],
        &[],
    );
    router_cfg
        .insert_json5("transport/link/tls/max_connections", "2")
        .unwrap();

    let router = zenoh::open(router_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();

    let locator = &router.bound_locators()[0];
    let tcp_addr = locator.address().as_str().to_owned();
    let tls_endpoint = format!("tls/{tcp_addr}");

    // Wave 1: 4 raw TCP clients speaking TLS 1.2 (exceeding max_connections = 2).
    let tls12_hello = craft_tls12_client_hello();
    for _ in 0..4 {
        let mut sock = TcpStream::connect(&tcp_addr).await.unwrap();
        sock.write_all(&tls12_hello).await.unwrap();
        let mut resp = [0_u8; 32];
        let read_res = timeout(Duration::from_secs(2), sock.read(&mut resp))
            .await
            .expect("TLS 1.2 downgrade attempt must not hang");
        // Rustls either emits a TLS Alert record (0x15) or closes/resets the socket.
        if let Ok(n) = read_res {
            if n > 0 {
                assert_eq!(
                    resp[0], 0x15,
                    "server must respond to TLS 1.2 ClientHello with TLS Alert (0x15), got {:#x}",
                    resp[0]
                );
            }
        }
    }

    // Wave 2: 4 raw TCP clients sending non-TLS garbage bytes.
    for payload in [
        &b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"[..],
        &b"\xff\x00\xfe\x01\x02\x03\x04\x05\x06\x07"[..],
        &b"\x16\x03\x03\xff\xfftruncated_oversized"[..],
        &b"ZENOH_RAW_PLAINTEXT_INTRUSION"[..],
    ] {
        let mut sock = TcpStream::connect(&tcp_addr).await.unwrap();
        let _ = sock.write_all(payload).await;
        let mut buf = [0_u8; 64];
        // Drain until server closes the rejected socket
        timeout(Duration::from_secs(2), async {
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        })
        .await
        .expect("garbage TCP connection must be closed promptly");
    }

    // Wave 3: 4 raw TCP clients stalling mid-handshake (0-byte stall & partial TLS record header).
    // Each must be evicted by `tls_handshake_timeout_ms=200` and return its semaphore permit.
    for partial in [false, true, false, true] {
        let started = Instant::now();
        let mut sock = TcpStream::connect(&tcp_addr).await.unwrap();
        if partial {
            // 5-byte TLS Handshake header promising 64 bytes that never arrive
            sock.write_all(&[0x16, 0x03, 0x01, 0x00, 0x40])
                .await
                .unwrap();
        }
        let mut buf = [0_u8; 16];
        let closed = timeout(Duration::from_secs(2), sock.read(&mut buf))
            .await
            .expect("stalled TLS handshake exceeded tls_handshake_timeout_ms=200");
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "expected EOF/reset, got {closed:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "stalled handshake took {:?}",
            started.elapsed()
        );
    }

    assert!(
        peer_identities(&router).await.is_empty(),
        "hostile raw TCP waves must produce zero Zenoh links"
    );

    // Proof that 0 of `max_connections = 2` permits leaked: 2 legitimate peers connect simultaneously.
    let dial_member = |aid: &str, timeout_ms: u64| {
        let mut cfg = session_config("client", &[], std::slice::from_ref(&tls_endpoint));
        cfg.insert_json5("connect/timeout_ms", &timeout_ms.to_string())
            .unwrap();
        zenoh::open(cfg).with_programmatic_tls(programmatic_tls(
            &cluster_member(aid),
            Trust::nodes([ROUTER_AID]),
        ))
    };

    let client_1 = dial_member("B_legit_1", 3000).await.unwrap();
    let client_2 = dial_member("B_legit_2", 3000).await.unwrap();
    assert_eq!(router.info().links().await.count(), 2);

    // And a 3rd concurrent client IS refused while all 2 permits are legitimately occupied.
    assert!(
        dial_member("B_overflow_3", 300).await.is_err(),
        "max_connections = 2 must refuse a 3rd concurrent TLS link"
    );

    // Releasing client_1 frees 1 permit so client_3 now succeeds.
    client_1.close().await.unwrap();
    timeout(IO_TIMEOUT, async {
        while router.info().links().await.count() != 1 {
            sleep(SHORT_POLL).await;
        }
    })
    .await
    .unwrap();

    let client_3 = dial_member("B_legit_3", 3000).await.unwrap();
    assert_eq!(router.info().links().await.count(), 2);

    for session in [client_2, client_3, router] {
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_outbound_stalled_tls_handshake_honors_handshake_timeout_and_releases_permit() {
    // Hostile TCP server that accepts TCP connections and stalls forever mid-TLS-handshake.
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_addr = stalled_listener.local_addr().unwrap();
    let hold_sockets = Arc::new(Mutex::new(Vec::new()));
    let hold_clone = Arc::clone(&hold_sockets);
    let stall_task = tokio::spawn(async move {
        while let Ok((stream, _)) = stalled_listener.accept().await {
            hold_clone.lock().unwrap().push(stream);
        }
    });

    // Healthy fallback router.
    let fallback_router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let fallback_addr = fallback_router.bound_locators()[0]
        .address()
        .as_str()
        .to_owned();

    // Outbound client configured with `max_connections = 1`, `open_timeout = 5000ms`,
    // and endpoint `tls_handshake_timeout_ms = 200` on a single-group failover list
    // `[stalled_primary, healthy_fallback]`.
    // If outbound `LinkManagerUnicastTls::new_link` honors `tls_handshake_timeout_ms = 200`,
    // the stalled primary aborts in ~200ms, releases the single `max_connections = 1` permit,
    // and immediately connects to `healthy_fallback` well within 2 seconds.
    let mut client_cfg = Config::default();
    for (path, value) in [
        ("mode", "\"client\"".to_owned()),
        ("scouting/multicast/enabled", "false".to_owned()),
        ("scouting/gossip/enabled", "false".to_owned()),
        ("transport/link/tls/max_connections", "1".to_owned()),
        ("transport/unicast/open_timeout", "5000".to_owned()),
        ("connect/timeout_ms", "2000".to_owned()),
        ("connect/exit_on_failure", "true".to_owned()),
        (
            "connect/endpoints",
            format!(
                r#"["tls/{stalled_addr}#tls_handshake_timeout_ms=200", "tls/{fallback_addr}#tls_handshake_timeout_ms=200"]"#
            ),
        ),
    ] {
        client_cfg.insert_json5(path, &value).unwrap();
    }

    let started = Instant::now();
    let opened = zenoh::open(client_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_failover_client"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await;
    let elapsed = started.elapsed();

    stall_task.abort();
    drop(hold_sockets);

    let client = opened.unwrap_or_else(|err| {
        panic!(
            "outbound dialer ignored tls_handshake_timeout_ms=200 on stalled server (elapsed {elapsed:?}): {err}"
        )
    });
    assert!(
        elapsed < Duration::from_secs(2),
        "outbound handshake took {elapsed:?} instead of ~200ms tls_handshake_timeout_ms"
    );
    assert_eq!(
        peer_identities(&client).await,
        vec![Some(cluster_router(ROUTER_AID))]
    );

    client.close().await.unwrap();
    fallback_router.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_cert_chain_and_server_rejected_identity_close_cleanly_and_release_permits() {
    let server_id = cluster_router(ROUTER_AID);
    let server_carrier = Carrier::new(&server_id);
    let no_client_auth_cfg = server_carrier.server_config_without_client_auth();
    let mtls_cfg = server_carrier.server_config(Trust::AnyCarrier);

    let require_client_cert = Arc::new(AtomicBool::new(false));
    let server_cfg_source = {
        let require_client_cert = Arc::clone(&require_client_cert);
        Arc::new(move || {
            if require_client_cert.load(Ordering::SeqCst) {
                Arc::clone(&mtls_cfg)
            } else {
                Arc::clone(&no_client_auth_cfg)
            }
        })
    };

    let router_tls = ProgrammaticTlsConfig {
        server_config: Some(server_cfg_source),
        client_config: server_carrier
            .programmatic_tls(Trust::AnyCarrier)
            .client_config,
        extract_peer_identity: Arc::new(|certs, _dir| {
            let id = read_identity(&certs[0])?;
            if &*id.node_aid == "B_revoked_post_handshake" {
                Err("KERI key state revoked after handshake".into())
            } else {
                Ok(id)
            }
        }),
    };

    let mut router_cfg = session_config("router", &["tls/127.0.0.1:0".to_owned()], &[]);
    router_cfg
        .insert_json5("transport/link/tls/max_connections", "1")
        .unwrap();
    let router = zenoh::open(router_cfg)
        .with_programmatic_tls(router_tls)
        .await
        .unwrap();
    let endpoint = router.bound_locators()[0].to_string();

    let dial_once = |tls: ProgrammaticTlsConfig| {
        let mut cfg = session_config("client", &[], std::slice::from_ref(&endpoint));
        cfg.insert_json5("connect/timeout_ms", "400").unwrap();
        zenoh::open(cfg).with_programmatic_tls(tls)
    };

    // Phase A: 3 handshakes where TLS 1.3 completes with an empty client certificate chain
    // (`server_config_without_client_auth`), forcing `verify_peer` to reject empty `peer_certificates()`.
    for _ in 0..3 {
        assert!(
            dial_once(programmatic_tls(
                &cluster_member("B_good"),
                Trust::nodes([ROUTER_AID]),
            ))
            .await
            .is_err(),
            "connection without client certificate chain must be refused"
        );
    }
    assert!(peer_identities(&router).await.is_empty());

    // Switch router to mTLS client-cert verification.
    require_client_cert.store(true, Ordering::SeqCst);

    // Phase B: 2 handshakes presenting `Carrier::anonymous()` (no KERI identity extension).
    for _ in 0..2 {
        let anon_tls = Carrier::anonymous().programmatic_tls(Trust::nodes([ROUTER_AID]));
        assert!(
            dial_once(anon_tls).await.is_err(),
            "anonymous certificate without KERI identity must be refused"
        );
    }
    assert!(peer_identities(&router).await.is_empty());

    // Phase C: 3 handshakes presenting a syntactically valid KERI carrier that passes TLS 1.3
    // `ClientCertVerifier` (`Trust::AnyCarrier`) and is then rejected on the server by
    // `ProgrammaticTlsConfig::extract_peer_identity`.
    for _ in 0..3 {
        assert!(
            dial_once(programmatic_tls(
                &cluster_member("B_revoked_post_handshake"),
                Trust::nodes([ROUTER_AID]),
            ))
            .await
            .is_err(),
            "server-side extract_peer_identity rejection must fail client session open"
        );
    }
    assert!(peer_identities(&router).await.is_empty());

    // Phase D: Under `max_connections = 1`, all 8 rejected attempts must have released the single
    // semaphore permit so a legitimate peer connects and serves traffic immediately.
    let legit = dial_once(programmatic_tls(
        &cluster_member("B_good"),
        Trust::nodes([ROUTER_AID]),
    ))
    .await
    .expect("legitimate peer failed to acquire connection slot after rejected peers");

    assert_eq!(
        peer_identities(&router).await,
        vec![Some(cluster_member("B_good"))]
    );

    legit.close().await.unwrap();
    router.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_server_config_carrier_rotation_preserves_live_link_and_serves_new_identity() {
    let router_v1 = cluster_router("B_router_v1");
    let router_v2 = cluster_router("B_router_v2");

    let active_server_cfg = Arc::new(RwLock::new(
        Carrier::new(&router_v1).server_config(Trust::AnyCarrier),
    ));
    let base_tls = Carrier::new(&router_v1).programmatic_tls(Trust::AnyCarrier);
    let rotating_tls = ProgrammaticTlsConfig {
        server_config: Some({
            let active_server_cfg = Arc::clone(&active_server_cfg);
            Arc::new(move || Arc::clone(&active_server_cfg.read().unwrap()))
        }),
        ..base_tls
    };

    let router = zenoh::open(session_config(
        "router",
        &["tls/127.0.0.1:0".to_owned()],
        &[],
    ))
    .with_programmatic_tls(rotating_tls)
    .await
    .unwrap();
    let endpoint = router.bound_locators()[0].to_string();

    router
        .declare_queryable("bombay/v1/mesh/topic/echo")
        .callback(|q: Query| {
            q.reply("bombay/v1/mesh/topic/echo", "pong").wait().unwrap();
        })
        .background()
        .await
        .unwrap();

    // Connection 1 dials before rotation and pins `B_router_v1`.
    let client_1 = zenoh::open(session_config(
        "client",
        &[],
        std::slice::from_ref(&endpoint),
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_member("B_client_1"),
        Trust::nodes(["B_router_v1"]),
    ))
    .await
    .unwrap();

    assert_eq!(
        peer_identities(&client_1).await,
        vec![Some(router_v1.clone())]
    );
    let _ = wait_until_served(&client_1, "bombay/v1/mesh/topic/echo").await;

    // Rotate the router's `Arc<ServerConfig>` in RAM to `B_router_v2` without restarting listener.
    *active_server_cfg.write().unwrap() = Carrier::new(&router_v2).server_config(Trust::AnyCarrier);

    // Connection 2 dials after rotation and strictly pins `B_router_v2` (would fail if v1 were served).
    let client_2 = zenoh::open(session_config(
        "client",
        &[],
        std::slice::from_ref(&endpoint),
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_member("B_client_2"),
        Trust::nodes(["B_router_v2"]),
    ))
    .await
    .unwrap();

    assert_eq!(
        peer_identities(&client_2).await,
        vec![Some(router_v2.clone())]
    );
    // Connection 1 must remain alive and retain its original `B_router_v1` link identity!
    assert_eq!(
        peer_identities(&client_1).await,
        vec![Some(router_v1.clone())]
    );
    assert_eq!(router.info().links().await.count(), 2);

    // Both connections continue to pass traffic concurrently.
    assert_eq!(
        collect_replies(&client_1, "bombay/v1/mesh/topic/echo").await[0].2,
        "pong"
    );
    assert_eq!(
        collect_replies(&client_2, "bombay/v1/mesh/topic/echo").await[0].2,
        "pong"
    );

    for session in [client_1, client_2, router] {
        session.close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_lived_carrier_certificate_tears_down_link_on_expiration_and_frees_slot() {
    let mut router_cfg = session_config("router", &["tls/127.0.0.1:0".to_owned()], &[]);
    router_cfg
        .insert_json5("transport/link/tls/close_link_on_expiration", "true")
        .unwrap();
    router_cfg
        .insert_json5("transport/link/tls/max_connections", "1")
        .unwrap();

    let mut router_tls = programmatic_tls(&cluster_router(ROUTER_AID), Trust::AnyCarrier);
    let short_admitted_once = Arc::new(AtomicBool::new(false));
    router_tls.extract_peer_identity = Arc::new({
        let short_admitted_once = Arc::clone(&short_admitted_once);
        move |certs, _dir| {
            let id = read_identity(&certs[0])?;
            // Reject any reconnect attempt using the already-expired short-lived carrier
            // (since `zenoh_test_tls::CarrierVerifier` ignores `_now`).
            if &*id.node_aid == "B_short_lived" && short_admitted_once.swap(true, Ordering::SeqCst)
            {
                return Err("short-lived carrier already expired".into());
            }
            Ok(id)
        }
    });

    let router = zenoh::open(router_cfg)
        .with_programmatic_tls(router_tls)
        .await
        .unwrap();
    let endpoint = router.bound_locators()[0].to_string();

    let link_events = router
        .info()
        .link_events_listener()
        .history(true)
        .await
        .unwrap();

    // Connect a peer presenting a short-lived leaf carrier whose post-truncation X.509 `notAfter`
    // TTL is strictly >= 2s (3s nominal guarantees > 2.0s after 1-second ASN.1 UTCTime truncation
    // so `notAfter` never crosses a second boundary mid-handshake).
    let mut expiring_cfg = session_config("peer", &[], std::slice::from_ref(&endpoint));
    expiring_cfg
        .insert_json5("connect/timeout_ms", "0")
        .unwrap();
    let short_carrier =
        Carrier::expiring_in(&cluster_member("B_short_lived"), Duration::from_secs(3));
    let connected_at = Instant::now();
    let expiring_peer = zenoh::open(expiring_cfg)
        .with_programmatic_tls(short_carrier.programmatic_tls(Trust::nodes([ROUTER_AID])))
        .await
        .unwrap();

    let added = timeout(IO_TIMEOUT, link_events.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(added.kind(), SampleKind::Put);
    assert_eq!(
        added.link().keri_identity(),
        Some(&cluster_member("B_short_lived"))
    );

    // Wait for `LinkCertExpirationManager` to actively tear down the link upon 2s carrier expiry.
    let removed = timeout(Duration::from_secs(6), link_events.recv_async())
        .await
        .expect("expired carrier link was not torn down within 6s")
        .unwrap();
    let lifetime = connected_at.elapsed();
    assert_eq!(removed.kind(), SampleKind::Delete);
    assert!(
        lifetime >= Duration::from_millis(1100) && lifetime < Duration::from_secs(6),
        "unexpected expiration teardown timing: {lifetime:?}"
    );

    timeout(Duration::from_secs(3), async {
        while router.info().links().await.count() != 0 {
            sleep(SHORT_POLL).await;
        }
    })
    .await
    .unwrap();

    // Verify the `max_connections = 1` semaphore permit was released on expiration teardown
    // so a fresh long-lived peer can immediately take the slot.
    let fresh_peer = zenoh::open(session_config(
        "client",
        &[],
        std::slice::from_ref(&endpoint),
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_member("B_fresh"),
        Trust::nodes([ROUTER_AID]),
    ))
    .await
    .expect("expired link teardown leaked the max_connections=1 semaphore permit");

    assert_eq!(
        peer_identities(&router).await,
        vec![Some(cluster_member("B_fresh"))]
    );

    for session in [expiring_peer, fresh_peer, router] {
        let _ = session.close().await;
    }
}

// ============================================================================
// Part 4: Supplemental Adversarial Traps & Direct Transport/Interceptor Audit
// ============================================================================

/// `[TRAP-2]` CRITICAL — Inline `accept_task` single-connection listener blackout
/// (`io/zenoh-links/zenoh-link-tls/src/unicast.rs:554-605`).
/// With `max_connections = 8` and `tls_handshake_timeout_ms = 1500`, a single raw TCP
/// socket that stalls sending 0 bytes must NOT block concurrent legitimate TLS handshakes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap2_stalled_tcp_handshake_does_not_blackout_concurrent_tls_clients() {
    let mut router_cfg = session_config(
        "router",
        &["tls/127.0.0.1:0#tls_handshake_timeout_ms=1500".to_owned()],
        &[],
    );
    router_cfg
        .insert_json5("transport/link/tls/max_connections", "8")
        .unwrap();
    let router = zenoh::open(router_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();

    let locator = &router.bound_locators()[0];
    let tcp_addr = locator.address().as_str().to_owned();
    let tls_endpoint = format!("tls/{tcp_addr}");

    // 1 raw TCP client connects and sends 0 bytes, stalling its TLS 1.3 handshake.
    let _stalled_tcp = TcpStream::connect(&tcp_addr).await.unwrap();
    sleep(Duration::from_millis(30)).await;

    // Immediately dial a legitimate TLS 1.3 Zenoh client while 7 of 8 permits are free.
    let started = Instant::now();
    let legit_client = zenoh::open(session_config(
        "client",
        &[],
        std::slice::from_ref(&tls_endpoint),
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_member("B_concurrent_legit"),
        Trust::nodes([ROUTER_AID]),
    ))
    .await
    .unwrap();
    let elapsed = started.elapsed();

    legit_client.close().await.unwrap();
    router.close().await.unwrap();

    assert!(
        elapsed < Duration::from_millis(400),
        "single stalled raw TCP socket blacked out TLS listener for {elapsed:?} (>= 400ms) despite max_connections=8!"
    );
}

/// `[TRAP-B2]` HIGH — `WhatAmI` ceiling vs `VerifiedLinkScope` & `OAM_LINKSTATE` routing-graph
/// injection (`zenoh/src/net/routing/interceptor/link_authorizer.rs:181`, `hat/router/mod.rs:376`).
/// Neither `FederatedPointToPoint` nor `ClusterMember` may establish a `WhatAmI::Router`
/// peer-router transport or inject `OAM_LINKSTATE` into an authorizing router's `routers_net`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_b2_non_router_link_scope_cannot_join_as_whatami_router_or_inject_oam() {
    let router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let endpoint = router.bound_locators()[0].to_string();

    for (impostor_label, impostor_identity) in [
        ("federated", federated("B_fed_router_impostor")),
        ("cluster_member", cluster_member("B_member_router_impostor")),
    ] {
        let mut impostor_cfg = session_config("router", &[], std::slice::from_ref(&endpoint));
        impostor_cfg
            .insert_json5("connect/timeout_ms", "600")
            .unwrap();
        let opened = zenoh::open(impostor_cfg)
            .with_programmatic_tls(programmatic_tls(
                &impostor_identity,
                Trust::nodes([ROUTER_AID]),
            ))
            .await;

        let admitted_routers: Vec<_> = router.info().routers_zid().await.collect();
        if let Ok(impostor_session) = opened {
            let impostor_zid = impostor_session.zid();
            let was_admitted_as_router = admitted_routers.contains(&impostor_zid);
            let _ = impostor_session.close().await;
            assert!(
                !was_admitted_as_router,
                "{impostor_label} peer {:?} was admitted as WhatAmI::Router into routers_net linkstate graph (routers_zid={admitted_routers:?})",
                impostor_identity.node_aid
            );
        }
    }

    router.close().await.unwrap();
}

/// `[TRAP-4a]` HIGH — Unauthenticated (`None`) and `FederatedPointToPoint` peers must NOT be
/// allowed `DeclareQueryable` on `bombay/v1-ready/*`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap4a_unauthenticated_and_federated_peers_cannot_declare_readiness_queryable()
{
    let fed = federated("B_guest");
    for readiness_key in [
        "bombay/v1-ready/*",
        "bombay/v1-ready/B_router",
        "bombay/v1-ready/B_guest",
    ] {
        assert!(
            !BombayLinkAuthorizer.allow_inbound(
                None,
                LinkFrameAction::DeclareQueryable,
                readiness_key
            ),
            "unauthenticated (None) peer must not DeclareQueryable on {readiness_key:?}"
        );
        assert!(
            !BombayLinkAuthorizer.allow_inbound(
                Some(&fed),
                LinkFrameAction::DeclareQueryable,
                readiness_key
            ),
            "FederatedPointToPoint peer must not DeclareQueryable on {readiness_key:?}"
        );
    }

    // Live router verification: a FederatedPointToPoint peer must not register a readiness
    // queryable (`bombay/v1-ready/*` or `bombay/v1-ready/B_guest`) on the cluster router.
    let router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let endpoint = router.bound_locators()[0].to_string();
    let guest = zenoh::open(session_config(
        "client",
        &[],
        std::slice::from_ref(&endpoint),
    ))
    .with_programmatic_tls(programmatic_tls(
        &federated("B_guest"),
        Trust::nodes([ROUTER_AID]),
    ))
    .await
    .unwrap();

    guest
        .declare_queryable("bombay/v1-ready/*")
        .callback(|q: Query| {
            let _ = q.reply("bombay/v1-ready/B_router", "hijacked_ready").wait();
        })
        .background()
        .await
        .unwrap();
    sleep(Duration::from_millis(100)).await;

    let hijacked = collect_replies(&router, "bombay/v1-ready/B_router").await;
    guest.close().await.unwrap();
    router.close().await.unwrap();

    assert!(
        hijacked.is_empty(),
        "FederatedPointToPoint guest hijacked cluster readiness probes via DeclareQueryable: {hijacked:?}"
    );
}

/// `[TRAP-4b]` HIGH — `FederatedPointToPoint` `Query` on `bombay/v1/federated/**` (wildcard scan
/// or foreign `<other_aid>`) transiting a router to another cluster node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap4b_federated_point_to_point_query_cannot_wildcard_scan_or_transit_router()
{
    let guest_id = federated("B_guest");
    assert!(
        !BombayLinkAuthorizer.allow_inbound(
            Some(&guest_id),
            LinkFrameAction::Query,
            "bombay/v1/federated/**"
        ),
        "FederatedPointToPoint peer must not issue wildcard scan Query on bombay/v1/federated/**"
    );
    assert!(
        !BombayLinkAuthorizer.allow_inbound(
            Some(&guest_id),
            LinkFrameAction::Query,
            "bombay/v1/federated/node/*/svc"
        ),
        "FederatedPointToPoint peer must not issue wildcard AID Query on bombay/v1/federated/node/*/svc"
    );

    // Live topology: FederatedPointToPoint `B_guest` -> `B_router` <- ClusterMember `B_other`.
    // `B_guest`'s point-to-point link terminates at `B_router`; `B_guest` must NOT transit
    // `B_router` to query `B_other`'s `bombay/v1/federated/node/B_other/svc`.
    let router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let peer_other = open_cluster_client(&router, "B_other").await;

    router
        .declare_queryable("bombay/v1/federated/node/B_router/svc")
        .callback(|q: Query| {
            q.reply("bombay/v1/federated/node/B_router/svc", "direct_router_svc")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();
    peer_other
        .declare_queryable("bombay/v1/federated/node/B_other/svc")
        .callback(|q: Query| {
            q.reply(
                "bombay/v1/federated/node/B_other/svc",
                "transited_other_svc",
            )
            .wait()
            .unwrap();
        })
        .background()
        .await
        .unwrap();
    let _ = wait_until_served(&router, "bombay/v1/federated/node/B_other/svc").await;

    let endpoint = router.bound_locators()[0].to_string();
    let guest = zenoh::open(session_config(
        "client",
        &[],
        std::slice::from_ref(&endpoint),
    ))
    .with_programmatic_tls(programmatic_tls(&guest_id, Trust::nodes([ROUTER_AID])))
    .await
    .unwrap();

    let _ = wait_until_served(&guest, "bombay/v1/federated/node/B_router/svc").await;
    let wildcard_leak = collect_replies(&guest, "bombay/v1/federated/**").await;
    let transit_leak = collect_replies(&guest, "bombay/v1/federated/node/B_other/svc").await;

    for session in [guest, peer_other, router] {
        session.close().await.unwrap();
    }

    assert!(
        wildcard_leak.is_empty(),
        "FederatedPointToPoint wildcard query enumerated cluster services: {wildcard_leak:?}"
    );
    assert!(
        transit_leak.is_empty(),
        "FederatedPointToPoint query transited router to reach foreign ClusterMember B_other: {transit_leak:?}"
    );
}

/// `[TRAP-F2-1]` HIGH — North-bound router `Interest { mode: Final }` panics south-bound client
/// hat (`hat/client/interests.rs:342`) while holding `zwrite!(self.tables.tables)`, permanently
/// poisoning the client session's routing tables lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_f2_1_north_router_interest_final_does_not_panic_or_poison_client_tables()
{
    struct CaptureTransports {
        transports: Arc<Mutex<Vec<TransportUnicast>>>,
    }

    impl TransportEventHandler for CaptureTransports {
        fn new_unicast(
            &self,
            _peer: TransportPeer,
            transport: TransportUnicast,
        ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
            self.transports.lock().unwrap().push(transport);
            Ok(Arc::new(DummyTransportPeerEventHandler))
        }

        fn new_multicast(
            &self,
            _transport: zenoh_transport::multicast::TransportMulticast,
        ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
            Ok(Arc::new(DummyTransportMulticastEventHandler))
        }
    }

    let accepted_transports = Arc::new(Mutex::new(Vec::new()));
    let router_mgr = TransportManager::builder()
        .whatami(WhatAmI::Router)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        )))
        .build(Arc::new(CaptureTransports {
            transports: Arc::clone(&accepted_transports),
        }))
        .unwrap();

    let locator = router_mgr
        .add_listener_unicast(EndPoint::new("tls", "127.0.0.1:0", "", "").unwrap())
        .await
        .unwrap();
    let endpoint = locator.to_string();

    // Victim client session WITH BombayLinkAuthorizer enabled (`InterestMode::Final` bypasses it!).
    let victim_client = zenoh::open(session_config("client", &[], &[endpoint]))
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_victim_client"),
            Trust::nodes([ROUTER_AID]),
        ))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap();

    let router_side_transport = timeout(IO_TIMEOUT, async {
        loop {
            if let Some(t) = accepted_transports.lock().unwrap().first().cloned() {
                return t;
            }
            sleep(SHORT_POLL).await;
        }
    })
    .await
    .unwrap();

    // Send a single north-bound `Interest { mode: Final }` frame over TLS to `victim_client`.
    let mut interest_final = Interest {
        id: 1,
        mode: InterestMode::Final,
        options: InterestOptions::ALL,
        wire_expr: None,
        ext_qos: interest::ext::QoSType::INTEREST,
        ext_tstamp: None,
        ext_nodeid: interest::ext::NodeIdType::DEFAULT,
    };
    router_side_transport
        .schedule(NetworkMessageMut {
            body: NetworkBodyMut::Interest(&mut interest_final),
            reliability: Reliability::Reliable,
        })
        .unwrap();

    // Allow the client's RX task to process the `InterestMode::Final` frame.
    sleep(Duration::from_millis(120)).await;

    // Probe whether `victim_client`'s routing tables `RwLock` was poisoned by an RX panic.
    let probe_res = AssertUnwindSafe(async {
        let sub = victim_client
            .declare_subscriber("bombay/v1/mesh/topic/ok")
            .await?;
        sub.undeclare().await
    })
    .catch_unwind()
    .await;

    router_mgr.close().await;
    let _ = AssertUnwindSafe(async { victim_client.close().await })
        .catch_unwind()
        .await;

    assert!(
        probe_res.is_ok(),
        "north-bound InterestMode::Final panicked client RX worker and poisoned client tables RwLock!"
    );
    probe_res.unwrap().unwrap();
}

/// `[TRAP-F2-2]` HIGH — Endpoint migration (`reprobe_preferred_endpoints` /
/// `update_connect_endpoints`) tears down the live transport and clears `session.endpoints`
/// after a raw TCP probe before verifying TLS, stranding `WhatAmI::Client` permanently offline
/// when the target TCP port accepts TCP SYN but fails TLS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_f2_2_endpoint_update_and_reprobe_do_not_strand_client_when_tcp_open_fails_tls(
) {
    // Reserve an ephemeral port that initially refuses TCP (`ECONNREFUSED`) so initial `zenoh::open`
    // falls back immediately to `healthy_router` (index 1).
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let broken_addr = reserved.local_addr().unwrap();
    let broken_ep = format!("tls/{broken_addr}");
    drop(reserved);

    let healthy_router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let healthy_ep = healthy_router.bound_locators()[0].to_string();

    let mut client_cfg = session_config("client", &[], &[broken_ep.clone(), healthy_ep.clone()]);
    client_cfg.insert_json5("connect/timeout_ms", "0").unwrap();
    let client = zenoh::open(client_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_migrating_client"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await
        .unwrap();
    assert_eq!(client.info().links().await.count(), 1);

    // Persistent auto-reconnecting client (`connect/timeout_ms = -1`, `exit_on_failure = false`)
    // initially connected to `healthy_ep`.
    let mut persistent_cfg = session_config("client", &[], std::slice::from_ref(&healthy_ep));
    persistent_cfg
        .insert_json5("connect/timeout_ms", "-1")
        .unwrap();
    persistent_cfg
        .insert_json5("connect/exit_on_failure", "false")
        .unwrap();
    let persistent_client = zenoh::open(persistent_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_persistent_client"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await
        .unwrap();
    assert_eq!(persistent_client.info().links().await.count(), 1);

    // Now start a TCP listener on `broken_addr` that accepts TCP SYN (passing `probe_endpoint_reachable`)
    // and immediately speaks non-TLS bytes + closes (failing TLS 1.3 handshake).
    let broken_tcp = TcpListener::bind(broken_addr).await.unwrap();
    let broken_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = broken_tcp.accept().await {
            let _ = sock.write_all(b"NOT_TLS").await;
            let _ = sock.shutdown().await;
        }
    });

    let transport_events = client
        .info()
        .transport_events_listener()
        .history(false)
        .await
        .unwrap();

    // 1. `reprobe_preferred_endpoints`: `broken_ep` accepts TCP but fails TLS; the existing
    // healthy transport to `healthy_router` must NOT be torn down before `broken_ep` proves TLS!
    let _ = client
        .reprobe_preferred_endpoints(Duration::from_millis(250))
        .await
        .unwrap();
    let dropped_healthy_during_reprobe =
        timeout(Duration::from_millis(150), transport_events.recv_async())
            .await
            .is_ok_and(|res| res.is_ok_and(|ev| ev.kind() == SampleKind::Delete));

    // 2. `update_connect_endpoints`: point `persistent_client` (`connect/timeout_ms = -1`) to
    // `[broken_ep]` while TLS is failing, then replace `broken_tcp` with a real TLS router on that
    // exact port and verify `persistent_client` is NOT permanently stranded offline!
    let _ = persistent_client
        .update_connect_endpoints(vec![broken_ep.clone()], Duration::from_millis(250))
        .await;

    broken_task.abort();
    let _ = broken_task.await;
    sleep(Duration::from_millis(40)).await;

    let recovered_router = zenoh::open(session_config(
        "router",
        &[format!("tls/{broken_addr}")],
        &[],
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_router(ROUTER_AID),
        Trust::AnyCarrier,
    ))
    .await;

    let mut client_reconnected = false;
    if let Ok(ref router_2) = recovered_router {
        client_reconnected = timeout(Duration::from_millis(1200), async {
            loop {
                if persistent_client.info().links().await.count() > 0 {
                    return true;
                }
                sleep(SHORT_POLL).await;
            }
        })
        .await
        .unwrap_or(false);
        let _ = router_2.close().await;
    }

    persistent_client.close().await.unwrap();
    client.close().await.unwrap();
    healthy_router.close().await.unwrap();

    assert!(
        !dropped_healthy_during_reprobe,
        "reprobe_preferred_endpoints tore down the live fallback TLS transport before verifying TLS on the preferred TCP port!"
    );
    assert!(
        client_reconnected,
        "update_connect_endpoints cleared session.endpoints and permanently stranded WhatAmI::Client offline after initial TLS failure!"
    );
}

/// `[TRAP-F2-3]` HIGH — Same-peer KERI identity check in `TransportUnicastUniversal::add_link`
/// (`io/zenoh-transport/src/unicast/universal/transport.rs:195-229, 316-321`) passes vacuously
/// when `guard.get_links()` is empty (`0` links) during last-link `del_link` teardown, allowing
/// a different KERI identity (`B_attacker`) claiming the same unauthenticated `ZenohId` to graft
/// onto `B_victim`'s transport and `TransportPeerEventHandler`!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_f2_3_vacuous_keri_identity_check_during_last_link_teardown() {
    struct TeardownWindowHandler {
        entered_del_link: Arc<Notify>,
        release_del_link: Arc<Notify>,
        new_unicast_count: Arc<AtomicUsize>,
    }

    struct PeerBoundHandler {
        entered_del_link: Arc<Notify>,
        release_del_link: Arc<Notify>,
    }

    impl TransportPeerEventHandler for PeerBoundHandler {
        fn handle_message(&self, _msg: NetworkMessageMut) -> ZResult<()> {
            Ok(())
        }
        fn new_link(&self, _src: LinkCommons) {}
        fn del_link(&self, _link: LinkCommons) {
            self.entered_del_link.notify_waiters();
            // Pause inside `spawn_blocking` right after `self.links.remove_link` popped the last link
            // (`get_links()` is now `[]`) and before `self.delete()` marks `TransportStatus::Closed`.
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(async {
                let _ = timeout(Duration::from_secs(2), self.release_del_link.notified()).await;
            });
        }
        fn closed(&self) {}
        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    impl TransportEventHandler for TeardownWindowHandler {
        fn new_unicast(
            &self,
            _peer: TransportPeer,
            _transport: TransportUnicast,
        ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
            self.new_unicast_count.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(PeerBoundHandler {
                entered_del_link: Arc::clone(&self.entered_del_link),
                release_del_link: Arc::clone(&self.release_del_link),
            }))
        }

        fn new_multicast(
            &self,
            _transport: zenoh_transport::multicast::TransportMulticast,
        ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
            Ok(Arc::new(DummyTransportMulticastEventHandler))
        }
    }

    let entered_del_link = Arc::new(Notify::new());
    let release_del_link = Arc::new(Notify::new());
    let new_unicast_count = Arc::new(AtomicUsize::new(0));

    let listener_mgr = TransportManager::builder()
        .whatami(WhatAmI::Router)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        )))
        .build(Arc::new(TeardownWindowHandler {
            entered_del_link: Arc::clone(&entered_del_link),
            release_del_link: Arc::clone(&release_del_link),
            new_unicast_count: Arc::clone(&new_unicast_count),
        }))
        .unwrap();

    let locator = listener_mgr
        .add_listener_unicast(EndPoint::new("tls", "127.0.0.1:0", "", "").unwrap())
        .await
        .unwrap();
    let endpoint: EndPoint = locator.into();

    let shared_zid = ZenohIdProto::try_from([0x77, 0x11, 0x22, 0x33]).unwrap();

    // 1. Legitimate `B_victim` establishes transport with `shared_zid`.
    let victim_mgr = TransportManager::builder()
        .zid(shared_zid)
        .whatami(WhatAmI::Client)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_member("B_victim"),
            Trust::nodes([ROUTER_AID]),
        )))
        .build(Arc::new(DummyTransportEventHandler))
        .unwrap();

    let victim_transport = victim_mgr
        .open_transport_unicast(endpoint.clone())
        .await
        .unwrap();
    assert_eq!(new_unicast_count.load(Ordering::SeqCst), 1);

    // Trigger `del_link` (non-session link close) so `listener_mgr` pops the last link (`0` links)
    // and pauses inside `callback.del_link`.
    let del_waiter = entered_del_link.notified();
    drop(victim_transport);
    victim_mgr.close().await;
    timeout(IO_TIMEOUT, del_waiter).await.unwrap();

    // 2. While `B_victim`'s transport has `0` links in `self.links` and is still `Alive`,
    // `B_attacker` dials claiming the SAME `shared_zid` with a DIFFERENT KERI certificate!
    let attacker_mgr = TransportManager::builder()
        .zid(shared_zid)
        .whatami(WhatAmI::Client)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_member("B_attacker"),
            Trust::nodes([ROUTER_AID]),
        )))
        .build(Arc::new(DummyTransportEventHandler))
        .unwrap();

    let attacker_open = attacker_mgr.open_transport_unicast(endpoint).await;
    let new_transports_created = new_unicast_count.load(Ordering::SeqCst);

    release_del_link.notify_waiters();
    attacker_mgr.close().await;
    listener_mgr.close().await;

    // `B_attacker` MUST NEVER succeed in grafting onto `B_victim`'s transport (`new_unicast_count == 1`)!
    assert!(
        !(attacker_open.is_ok() && new_transports_created == 1),
        "B_attacker grafted onto B_victim's existing TransportUnicast (new_unicast_count=1) because 0-link KERI identity check passed vacuously!"
    );
}

/// `[TRAP-F2-4]` HIGH — Out-of-range `initial_sn` in `OpenSyn` fails `t.add_link` inside
/// `init_new_transport_unicast` (`io/zenoh-transport/src/unicast/manager.rs:756-759`) while
/// holding `self.state.unicast.transports`, calling `t.close()` -> `del_transport_unicast()`
/// and self-deadlocking `transports` for the entire `open_timeout`!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_f2_4_out_of_range_initial_sn_self_deadlocks_transports_lock() {
    let mut router_cfg = session_config("router", &["tls/127.0.0.1:0".to_owned()], &[]);
    router_cfg
        .insert_json5("transport/unicast/open_timeout", "2000")
        .unwrap();
    let router = open_authorizing_router_with_cfg(router_cfg).await;
    let locator = router.bound_locators()[0].clone();
    let endpoint_str = locator.to_string();

    // Open a raw authenticated TLS link to `router` and send `InitSyn(FrameSN = U8)` + `OpenSyn(initial_sn = 200)`.
    let (tx, _rx) = flume::unbounded();
    let raw_tls_mgr = LinkManagerUnicastTls::new(tx).with_programmatic_tls(programmatic_tls(
        &cluster_member("B_malformed_sn"),
        Trust::nodes([ROUTER_AID]),
    ));
    let link = raw_tls_mgr.new_link(locator.into()).await.unwrap();

    let codec = Zenoh080::new();
    let mut res = Resolution::default();
    res.set(Field::FrameSN, Bits::U8); // max valid SN mask is 0x7f (127)
    let attacker_zid = ZenohIdProto::try_from([0x99, 0x88, 0x77, 0x66]).unwrap();

    let init_syn: TransportMessage = InitSyn {
        version: zenoh_protocol::VERSION,
        whatami: WhatAmI::Client,
        zid: attacker_zid,
        batch_size: 8192,
        resolution: res,
        ext_qos: None,
        ext_qos_link: None,
        ext_auth: None,
        ext_mlink: None,
        ext_lowlatency: None,
        ext_compression: None,
        ext_patch: zenoh_protocol::transport::init::ext::PatchType::NONE,
        ext_region_name: None,
    }
    .into();

    let mut payload = Vec::new();
    codec.write(&mut payload.writer(), &init_syn).unwrap();
    let mut framed = (payload.len() as u16).to_le_bytes().to_vec();
    framed.extend_from_slice(&payload);
    link.write_all(&framed, None).await.unwrap();

    // Read `InitAck` to obtain the valid server cookie.
    let mut len_bytes = [0_u8; 2];
    link.read_exact(&mut len_bytes, None).await.unwrap();
    let mut ack_bytes = vec![0_u8; usize::from(u16::from_le_bytes(len_bytes))];
    link.read_exact(&mut ack_bytes, None).await.unwrap();
    let ack_msg: TransportMessage = codec.read(&mut ack_bytes.as_slice().reader()).unwrap();
    let TransportBody::InitAck(init_ack) = ack_msg.body else {
        panic!("expected InitAck, got {ack_msg:?}");
    };

    // Send `OpenSyn` with `initial_sn = 200` (> 127 for Bits::U8), triggering `SeqNum::set` failure.
    let open_syn: TransportMessage = OpenSyn {
        lease: Duration::from_secs(10),
        initial_sn: 200,
        cookie: init_ack.cookie,
        ext_qos: None,
        ext_auth: None,
        ext_mlink: None,
        ext_lowlatency: None,
        ext_compression: None,
        ext_remote_bound: None,
    }
    .into();
    let mut open_payload = Vec::new();
    codec.write(&mut open_payload.writer(), &open_syn).unwrap();
    let mut open_framed = (open_payload.len() as u16).to_le_bytes().to_vec();
    open_framed.extend_from_slice(&open_payload);
    link.write_all(&open_framed, None).await.unwrap();

    sleep(Duration::from_millis(40)).await;

    // Immediately connect a legitimate client with `connect/timeout_ms = 600`:
    // `transports` mutex MUST NOT be self-deadlocked for `open_timeout` (2000ms)!
    let mut legit_cfg = session_config("client", &[], &[endpoint_str]);
    legit_cfg.insert_json5("connect/timeout_ms", "600").unwrap();
    let started = Instant::now();
    let legit_res = zenoh::open(legit_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_legit_after_bad_sn"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await;
    let elapsed = started.elapsed();

    let _ = link.close().await;
    if let Ok(legit) = &legit_res {
        let _ = legit.close().await;
    }
    let _ = timeout(Duration::from_secs(3), router.close()).await;

    assert!(
        legit_res.is_ok() && elapsed < Duration::from_millis(550),
        "malformed OpenSyn initial_sn=200 self-deadlocked router transports mutex for {elapsed:?}: {legit_res:?}"
    );
}

async fn open_authorizing_router_with_cfg(config: Config) -> Session {
    zenoh::open(config)
        .with_programmatic_tls(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        ))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap()
}

/// `[TRAP-F2-5]` HIGH — When the new-link handoff channel is full (`manager.try_send` returns
/// `Err(Full(link))`), `rejected.into_inner().close().await?` in `accept_task`
/// (`io/zenoh-links/zenoh-link-tls/src/unicast.rs:652-653`) propagates a peer TCP-RST shutdown
/// I/O error via `?`, exiting `accept_task` and permanently killing the TLS listener!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_f2_5_full_channel_rejected_link_close_error_kills_tls_listener() {
    let conn_counter = Arc::new(AtomicUsize::new(0));
    let (conn2_in_extract_tx, conn2_in_extract_rx) = std::sync::mpsc::channel::<()>();
    let (release_conn2_tx, release_conn2_rx) = std::sync::mpsc::channel::<()>();
    let release_conn2_rx = Arc::new(Mutex::new(release_conn2_rx));

    let mut server_tls = programmatic_tls(&cluster_router(ROUTER_AID), Trust::AnyCarrier);
    server_tls.extract_peer_identity = Arc::new({
        let conn_counter = Arc::clone(&conn_counter);
        let release_conn2_rx = Arc::clone(&release_conn2_rx);
        move |certs, _dir| {
            let n = conn_counter.fetch_add(1, Ordering::SeqCst) + 1;
            let id = read_identity(&certs[0])?;
            if n == 2 {
                let _ = conn2_in_extract_tx.send(());
                let _ = release_conn2_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2));
            }
            Ok(id)
        }
    });

    // Bounded channel of capacity 1 simulating full handoff backpressure.
    let (publication, incoming) = flume::bounded(1);
    let listener_mgr = LinkManagerUnicastTls::new(publication).with_programmatic_tls(server_tls);
    let locator = listener_mgr
        .new_listener(EndPoint::new("tls", "127.0.0.1:0", "", "").unwrap())
        .await
        .unwrap();
    let target_addr = locator.address().as_str().to_owned();

    let (dial_tx, _dial_rx) = flume::unbounded();
    let dialer_mgr = LinkManagerUnicastTls::new(dial_tx).with_programmatic_tls(programmatic_tls(
        &cluster_member("B_dialer"),
        Trust::nodes([ROUTER_AID]),
    ));

    // Connection 1 fills `incoming` (wait until `accept_task` pushes `link_1` into `incoming`).
    let link_1 = dialer_mgr.new_link(locator.clone().into()).await.unwrap();
    timeout(IO_TIMEOUT, async {
        while incoming.is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(incoming.len(), 1);

    // TCP relay for Connection 2 so we can fire a hard TCP `RST` (`SO_LINGER = 0`) into the
    // server's accepted socket right before `publication.try_send` -> `rejected.close().await?`.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let upstream_holder = Arc::new(Mutex::new(None));
    let upstream_holder_clone = Arc::clone(&upstream_holder);
    let target_addr_clone = target_addr.clone();

    let proxy_task = tokio::spawn(async move {
        let (mut client_sock, _) = proxy_listener.accept().await.unwrap();
        let upstream_sock = TcpStream::connect(&target_addr_clone).await.unwrap();
        let std_clone = upstream_sock.into_std().unwrap();
        let reset_handle = std_clone.try_clone().unwrap();
        let mut upstream_sock = TcpStream::from_std(std_clone).unwrap();
        *upstream_holder_clone.lock().unwrap() = Some(reset_handle);
        let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream_sock).await;
    });

    let proxy_ep = EndPoint::new("tls", proxy_addr.to_string(), "", "").unwrap();
    let dial_2 = tokio::spawn({
        let dialer_mgr = LinkManagerUnicastTls::new(flume::unbounded().0).with_programmatic_tls(
            programmatic_tls(&cluster_member("B_rst_peer"), Trust::nodes([ROUTER_AID])),
        );
        async move { dialer_mgr.new_link(proxy_ep).await }
    });

    // Wait until server completed TLS 1.3 handshake on Connection 2 and is paused in `extract_peer_identity`.
    tokio::task::spawn_blocking(move || {
        conn2_in_extract_rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
    })
    .await
    .unwrap();
    let _ = timeout(IO_TIMEOUT, dial_2).await;
    proxy_task.abort();
    let _ = proxy_task.await;

    // Send TCP RST (`SO_LINGER = 0` + close) to the server's accepted socket!
    if let Some(std_sock) = upstream_holder.lock().unwrap().take() {
        let _ = SockRef::from(&std_sock).set_linger(Some(Duration::ZERO));
        drop(std_sock);
    }
    sleep(Duration::from_millis(40)).await;

    // Release Connection 2: `publication.try_send` sees `Full`, calls `link.close().await?` on RST'd socket!
    let _ = release_conn2_tx.send(());
    sleep(Duration::from_millis(60)).await;

    // Drain Connection 1 so the channel has space again, and dial a legitimate Connection 3.
    let accepted_1 = incoming.recv_async().await.unwrap();
    let _ = accepted_1.close().await;
    let _ = link_1.close().await;

    let conn_3 = timeout(
        Duration::from_millis(800),
        dialer_mgr.new_link(locator.clone().into()),
    )
    .await;
    let del_res = listener_mgr
        .del_listener(&EndPoint::new("tls", target_addr, "", "").unwrap())
        .await;

    assert!(
        del_res.is_ok(),
        "accept_task exited permanently with error on rejected link close: {del_res:?}"
    );
    assert!(
        matches!(conn_3, Ok(Ok(_))),
        "TLS listener died permanently after full-channel rejected peer RST: {conn_3:?}"
    );
}

/// `[TRAP-F2-9]` MEDIUM — Setup timeout (`open_timeout`) expiring while `init_new_transport_unicast`
/// awaits `notify_new_link_unicast` (`io/zenoh-transport/src/unicast/manager.rs:780-797`) after
/// `guard.insert` + `start_tx()` and before `start_rx()` leaves a permanently registered,
/// RX-less zombie transport in `manager.get_transports_unicast()`!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_f2_9_setup_timeout_does_not_leak_tx_only_zombie_transport() {
    struct SlowNewLinkPeerHandler {
        rx_count: Arc<AtomicUsize>,
    }

    impl TransportPeerEventHandler for SlowNewLinkPeerHandler {
        fn handle_message(&self, _msg: NetworkMessageMut) -> ZResult<()> {
            self.rx_count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn new_link(&self, _src: LinkCommons) {
            // Exceeds `open_timeout = 200ms` during `notify_new_link_unicast`!
            std::thread::sleep(Duration::from_millis(400));
        }
        fn del_link(&self, _link: LinkCommons) {}
        fn closed(&self) {}
        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct SlowNewLinkHandler {
        rx_count: Arc<AtomicUsize>,
    }

    impl TransportEventHandler for SlowNewLinkHandler {
        fn new_unicast(
            &self,
            _peer: TransportPeer,
            _transport: TransportUnicast,
        ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
            Ok(Arc::new(SlowNewLinkPeerHandler {
                rx_count: Arc::clone(&self.rx_count),
            }))
        }
        fn new_multicast(
            &self,
            _transport: zenoh_transport::multicast::TransportMulticast,
        ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
            Ok(Arc::new(DummyTransportMulticastEventHandler))
        }
    }

    let rx_count = Arc::new(AtomicUsize::new(0));
    let listener_mgr = TransportManager::builder()
        .whatami(WhatAmI::Router)
        .unicast(
            TransportManager::config_unicast()
                .open_timeout(Duration::from_millis(200))
                .lease(Duration::from_secs(10)),
        )
        .programmatic_tls(Some(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        )))
        .build(Arc::new(SlowNewLinkHandler {
            rx_count: Arc::clone(&rx_count),
        }))
        .unwrap();

    let locator = listener_mgr
        .add_listener_unicast(EndPoint::new("tls", "127.0.0.1:0", "", "").unwrap())
        .await
        .unwrap();

    let caller_mgr = TransportManager::builder()
        .whatami(WhatAmI::Client)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_member("B_caller_f2_9"),
            Trust::nodes([ROUTER_AID]),
        )))
        .build(Arc::new(DummyTransportEventHandler))
        .unwrap();

    let _ = caller_mgr.open_transport_unicast(locator.into()).await;
    // Wait until `new_link` sleep has finished after `open_timeout` cancelled `accept_link`.
    sleep(Duration::from_millis(350)).await;

    let remaining = listener_mgr.get_transports_unicast().await;
    caller_mgr.close().await;
    listener_mgr.close().await;

    assert!(
        remaining.is_empty(),
        "setup open_timeout during notify_new_link_unicast leaked {} zombie TX-only transport(s) into TransportManager!",
        remaining.len()
    );
}

/// `[TRAP-F2-10]` MEDIUM — `del_transport_unicast(&self.config.zid)` (`manager.rs:972-974`)
/// removes from `self.state.unicast.transports` by bare `ZenohIdProto` without checking instance
/// pointer equality (and `TransportUnicastUniversal::delete` re-invokes `del_transport_unicast`
/// even after `*status == TransportStatus::Closed`), so a concurrent/stale `delete()` on closed
/// `T1` evicts a live reconnected replacement transport `T2` sharing the same `ZenohId`!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_f2_10_del_transport_zid_aba_does_not_evict_replacement_transport() {
    struct PauseFirstClosePeer {
        pause_this: bool,
        in_closed_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release_rx: Arc<Mutex<std::sync::mpsc::Receiver<()>>>,
    }

    impl TransportPeerEventHandler for PauseFirstClosePeer {
        fn handle_message(&self, _msg: NetworkMessageMut) -> ZResult<()> {
            Ok(())
        }
        fn new_link(&self, _src: LinkCommons) {}
        fn del_link(&self, _link: LinkCommons) {}
        fn closed(&self) {
            if self.pause_this {
                if let Some(tx) = self.in_closed_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let _ = self
                    .release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2));
            }
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct AbaHandler {
        count: AtomicUsize,
        in_closed_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release_rx: Arc<Mutex<std::sync::mpsc::Receiver<()>>>,
    }

    impl TransportEventHandler for AbaHandler {
        fn new_unicast(
            &self,
            _peer: TransportPeer,
            _transport: TransportUnicast,
        ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
            let idx = self.count.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(PauseFirstClosePeer {
                pause_this: idx == 0,
                in_closed_tx: Mutex::new(self.in_closed_tx.lock().unwrap().take()),
                release_rx: Arc::clone(&self.release_rx),
            }))
        }
        fn new_multicast(
            &self,
            _transport: zenoh_transport::multicast::TransportMulticast,
        ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
            Ok(Arc::new(DummyTransportMulticastEventHandler))
        }
    }

    let (in_closed_tx, in_closed_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let listener_mgr = TransportManager::builder()
        .whatami(WhatAmI::Router)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        )))
        .build(Arc::new(AbaHandler {
            count: AtomicUsize::new(0),
            in_closed_tx: Mutex::new(Some(in_closed_tx)),
            release_rx: Arc::new(Mutex::new(release_rx)),
        }))
        .unwrap();
    let ep: EndPoint = listener_mgr
        .add_listener_unicast(EndPoint::new("tls", "127.0.0.1:0", "", "").unwrap())
        .await
        .unwrap()
        .into();
    let peer_zid = ZenohIdProto::try_from([0xAB, 0xA0, 0x00, 0x01]).unwrap();

    let peer_1 = TransportManager::builder()
        .zid(peer_zid)
        .whatami(WhatAmI::Client)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_member("B_aba_peer"),
            Trust::nodes([ROUTER_AID]),
        )))
        .build(Arc::new(DummyTransportEventHandler))
        .unwrap();
    let _ = peer_1.open_transport_unicast(ep.clone()).await.unwrap();
    let t1_handle_a = listener_mgr.get_transport_unicast(&peer_zid).await.unwrap();
    let t1_handle_b = t1_handle_a.clone();

    // `c1` closes `T1` and pauses inside `cb.closed()` while holding `T1.status` and strong `Arc<T1>`.
    let c1 = tokio::spawn(async move { t1_handle_a.close().await });
    tokio::task::spawn_blocking(move || {
        in_closed_rx.recv_timeout(Duration::from_secs(3)).unwrap();
    })
    .await
    .unwrap();

    // Poll `c2_fut` once on a manually-stepped future: it upgrades `Weak<T1>` -> `Arc<T1>`,
    // enters `T1.delete()`, and suspends waiting on `T1.status` without advancing further!
    let mut c2_fut = Box::pin(t1_handle_b.close());
    assert!(futures::poll!(&mut c2_fut).is_pending());

    // Release `c1`: `T1` removes `peer_zid` from `listener_mgr.transports` and releases `T1.status`.
    let _ = release_tx.send(());
    c1.await.unwrap().unwrap();
    peer_1.close().await;

    // Peer immediately reconnects with the SAME `peer_zid`, registering live replacement `T2`!
    let peer_2 = TransportManager::builder()
        .zid(peer_zid)
        .whatami(WhatAmI::Client)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_member("B_aba_peer"),
            Trust::nodes([ROUTER_AID]),
        )))
        .build(Arc::new(DummyTransportEventHandler))
        .unwrap();
    let _t2_client = peer_2.open_transport_unicast(ep).await.unwrap();
    assert!(
        listener_mgr
            .get_transport_unicast(&peer_zid)
            .await
            .is_some(),
        "replacement T2 must be registered"
    );

    // Now drive `c2_fut` (stale `T1.close()`) to completion!
    let _ = c2_fut.await;

    let replacement_survived = listener_mgr
        .get_transport_unicast(&peer_zid)
        .await
        .is_some();

    peer_2.close().await;
    listener_mgr.close().await;

    assert!(
        replacement_survived,
        "stale T1.delete() executed del_transport_unicast(&zid) without Arc::ptr_eq and evicted live replacement T2!"
    );
}

/// `[TRAP-F2-11]` MEDIUM — `FaceContext::subscriber_interest_finalized` (`dispatcher/face.rs:96`)
/// is set-only (`true`) when `DeclareFinal` arrives and is NEVER reset when that local interest is
/// retired (`InterestMode::Final`), causing `hat/client` (`hat/client/pubsub.rs:170`) to silently
/// drop subsequent `client.put(...)` samples on a pinned `Resource` after a publisher/matching
/// listener undeclares!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_f2_11_set_only_subscriber_interest_finalized_silently_drops_client_put() {
    let router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let endpoint = router.bound_locators()[0].to_string();

    let client = zenoh::open(session_config("client", &[], &[endpoint]))
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_f2_11_client"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await
        .unwrap();
    let topic = "bombay/v1/mesh/topic/f2_11_sticky";

    // Pin the `Resource` on `client` so `res.face_ctxs[router_face]` outlives `temp_pub`.
    let pinned_ke = client.declare_keyexpr(topic).await.unwrap();

    // Declare and finalize a subscriber-interest via `matching_listener()`, setting
    // `res.face_ctxs[router_face].subscriber_interest_finalized = true`, then undeclare it!
    let temp_pub = client.declare_publisher(topic).await.unwrap();
    let temp_ml = temp_pub.matching_listener().await.unwrap();
    sleep(Duration::from_millis(80)).await;
    temp_ml.undeclare().await.unwrap();
    temp_pub.undeclare().await.unwrap();
    sleep(Duration::from_millis(80)).await;

    // Now a subscriber appears on `router` AFTER `client` retired its subscriber interest.
    let router_sub = router.declare_subscriber(topic).await.unwrap();
    sleep(Duration::from_millis(80)).await;

    // One-shot `client.put` MUST forward to `router` (since `client` no longer has an active
    // finalized subscriber interest) rather than dropping locally!
    client.put(&pinned_ke, "after_undeclare").await.unwrap();
    let received = timeout(Duration::from_millis(600), router_sub.recv_async()).await;

    router_sub.undeclare().await.unwrap();
    client.undeclare(pinned_ke).await.unwrap();
    client.close().await.unwrap();
    router.close().await.unwrap();

    assert!(
        matches!(received, Ok(Ok(_))),
        "set-only FaceContext::subscriber_interest_finalized silently dropped client.put after interest retirement!"
    );
}

/// `[TRAP-F2-12]` MEDIUM — On a `WhatAmI::Peer` gateway with a south client subregion, an
/// upstream north router, and a north peer neighbor, an inbound `InterestMode::CurrentFuture` +
/// `InterestMode::Final` on `Region::North` triggers `debug_assert!(!self.region().bound().is_north())` /
/// `debug_assert!(ctx.src_face.region.bound().is_south())` in `hat/peer/interests.rs:696,219`
/// (poisoning `gateway_peer`'s `tables` `RwLock`!) and unconditionally retires the south client's
/// active equal interest on the upstream router (`hat/peer/interests.rs:226-227`)!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_trap_f2_12_north_peer_interest_final_panics_gateway_and_retires_south_interest(
) {
    let upstream_router = zenoh::open(session_config(
        "router",
        &["tls/127.0.0.1:0".to_owned()],
        &[],
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_router(ROUTER_AID),
        Trust::AnyCarrier,
    ))
    .await
    .unwrap();
    let upstream_ep = upstream_router.bound_locators()[0].to_string();

    let mut gateway_cfg = session_config(
        "peer",
        &["tls/127.0.0.1:0".to_owned()],
        std::slice::from_ref(&upstream_ep),
    );
    gateway_cfg
        .insert_json5(
            "gateway",
            r#"{"south": [{"filters": [{"modes": ["client"]}]}]}"#,
        )
        .unwrap();
    let gateway_peer = zenoh::open(gateway_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_router("B_gateway"),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();
    let gw_locator = gateway_peer.bound_locators()[0].clone();
    let gw_ep = gw_locator.to_string();

    // South client (matched by gateway south filter `modes: ["client"]`).
    let south_client = zenoh::open(session_config("client", &[], std::slice::from_ref(&gw_ep)))
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_south_client"),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();

    let topic = "bombay/v1/mesh/topic/region_shared";
    let south_sub = south_client.declare_subscriber(topic).await.unwrap();
    sleep(Duration::from_millis(100)).await;

    // Sanity check: publications from `upstream_router` reach `south_sub` via `gateway_peer`.
    upstream_router.put(topic, "warmup").await.unwrap();
    timeout(IO_TIMEOUT, south_sub.recv_async())
        .await
        .unwrap()
        .unwrap();

    // Connect a `WhatAmI::Peer` transport in `gateway_peer`'s `Region::North` and send
    // `Interest { id: 77, mode: CurrentFuture }` followed by `Interest { id: 77, mode: Final }`.
    let north_peer_mgr = TransportManager::builder()
        .whatami(WhatAmI::Peer)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_member("B_north_peer"),
            Trust::AnyCarrier,
        )))
        .build(Arc::new(DummyTransportEventHandler))
        .unwrap();
    let north_transport = north_peer_mgr
        .open_transport_unicast(gw_locator.into())
        .await
        .unwrap();

    let mut interest_open = Interest {
        id: 77,
        mode: InterestMode::CurrentFuture,
        options: InterestOptions::SUBSCRIBERS,
        wire_expr: Some(topic.into()),
        ext_qos: interest::ext::QoSType::INTEREST,
        ext_tstamp: None,
        ext_nodeid: interest::ext::NodeIdType::DEFAULT,
    };
    north_transport
        .schedule(NetworkMessageMut {
            body: NetworkBodyMut::Interest(&mut interest_open),
            reliability: Reliability::Reliable,
        })
        .unwrap();
    sleep(Duration::from_millis(60)).await;

    let mut interest_close = Interest {
        id: 77,
        mode: InterestMode::Final,
        options: InterestOptions::SUBSCRIBERS,
        wire_expr: None,
        ext_qos: interest::ext::QoSType::INTEREST,
        ext_tstamp: None,
        ext_nodeid: interest::ext::NodeIdType::DEFAULT,
    };
    north_transport
        .schedule(NetworkMessageMut {
            body: NetworkBodyMut::Interest(&mut interest_close),
            reliability: Reliability::Reliable,
        })
        .unwrap();
    sleep(Duration::from_millis(120)).await;

    // Verify `gateway_peer`'s `tables` RwLock was NOT poisoned and `south_sub` STILL receives
    // publications from `upstream_router`!
    let gw_alive = AssertUnwindSafe(async {
        let probe = gateway_peer
            .declare_subscriber("bombay/v1/mesh/topic/probe_gw")
            .await?;
        probe.undeclare().await
    })
    .catch_unwind()
    .await;

    upstream_router
        .put(topic, "after_north_final")
        .await
        .unwrap();
    let south_recv = timeout(Duration::from_millis(700), south_sub.recv_async()).await;

    north_peer_mgr.close().await;
    let _ = AssertUnwindSafe(async { south_client.close().await })
        .catch_unwind()
        .await;
    let _ = AssertUnwindSafe(async { gateway_peer.close().await })
        .catch_unwind()
        .await;
    let _ = AssertUnwindSafe(async { upstream_router.close().await })
        .catch_unwind()
        .await;

    assert!(
        gw_alive.is_ok(),
        "north peer InterestMode::Final panicked gateway_peer in hat/peer/interests.rs and poisoned gateway tables!"
    );
    assert!(
        matches!(south_recv, Ok(Ok(_))),
        "north peer InterestMode::Final retired south client's active upstream interest!"
    );
}

/// `[AUDIT-LL-1]` HIGH — Direct Part 1 audit finding in `io/zenoh-transport/src/unicast/lowlatency/transport.rs:193,205`:
/// `TransportUnicastLowlatency::get_links()` and `get_auth_ids()` call `tokio::runtime::Handle::current()`
/// + `tokio::task::block_in_place`, panicking unconditionally whenever `session.info().links().wait()`
/// runs on a plain OS thread (or `.await` runs on a `current_thread` Tokio runtime)!
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn red_witness_audit_lowlatency_session_info_links_wait_panics_outside_tokio_runtime() {
    let mut router_cfg = session_config("peer", &["tls/127.0.0.1:0".to_owned()], &[]);
    router_cfg
        .insert_json5("transport/unicast/lowlatency", "true")
        .unwrap();
    router_cfg
        .insert_json5("transport/unicast/qos/enabled", "false")
        .unwrap();

    let listener = zenoh::open(router_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();
    let endpoint = listener.bound_locators()[0].to_string();

    let mut dial_cfg = session_config("peer", &[], &[endpoint]);
    dial_cfg
        .insert_json5("transport/unicast/lowlatency", "true")
        .unwrap();
    dial_cfg
        .insert_json5("transport/unicast/qos/enabled", "false")
        .unwrap();
    let dialer = zenoh::open(dial_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_ll_peer"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await
        .unwrap();

    // Calling synchronous `session.info().links().wait()` from a plain OS thread (the explicit
    // purpose of `zenoh::Wait`) panics inside `TransportUnicastLowlatency::get_links()` at
    // `tokio::runtime::Handle::current()`!
    let listener_clone = listener.clone();
    let thread_res =
        std::thread::spawn(move || listener_clone.info().links().wait().collect::<Vec<_>>()).join();

    dialer.close().await.unwrap();
    listener.close().await.unwrap();

    assert!(
        thread_res.is_ok(),
        "TransportUnicastLowlatency::get_links() panicked on plain OS thread via Handle::current() + block_in_place!"
    );
}

/// `[AUDIT-ACL-1]` HIGH — Direct Part 1 audit finding in
/// `zenoh/src/net/routing/interceptor/access_control.rs:739-747`:
/// `Link::auth_identifier()` (`api/info.rs:413`) maps `LinkAuthId::KeriTls(id)` to `Some(node_aid)`,
/// yet `AclEnforcer` ignores `LinkAuthId::KeriTls(_)` when building `cert_common_names`, silently
/// failing every `cert_common_names` ACL rule on programmatic KERI TLS 1.3 sessions!
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn red_witness_audit_acl_cert_common_names_ignores_keri_tls_identity() {
    let mut router_cfg = session_config("router", &["tls/127.0.0.1:0".to_owned()], &[]);
    router_cfg
        .insert_json5(
            "access_control",
            r#"{
                "enabled": true,
                "default_permission": "deny",
                "rules": [{
                    "id": "allow_keri_member",
                    "messages": ["put", "declare_subscriber", "query", "declare_queryable", "reply"],
                    "flows": ["ingress", "egress"],
                    "permission": "allow",
                    "key_exprs": ["acl/keri/**"]
                }],
                "subjects": [{
                    "id": "member_subject",
                    "cert_common_names": ["B_acl_member"]
                }],
                "policies": [{
                    "rules": ["allow_keri_member"],
                    "subjects": ["member_subject"]
                }]
            }"#,
        )
        .unwrap();

    let router = zenoh::open(router_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();
    router
        .declare_queryable("acl/keri/ping")
        .callback(|q: Query| {
            q.reply("acl/keri/ping", "allowed").wait().unwrap();
        })
        .background()
        .await
        .unwrap();

    let endpoint = router.bound_locators()[0].to_string();
    let client = zenoh::open(session_config("client", &[], &[endpoint]))
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_acl_member"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await
        .unwrap();

    let [link] = router
        .info()
        .links()
        .await
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert_eq!(link.auth_identifier(), Some("B_acl_member"));

    let replies = collect_replies(&client, "acl/keri/ping").await;
    client.close().await.unwrap();
    router.close().await.unwrap();

    assert_eq!(
        replies.len(),
        1,
        "access_control cert_common_names=['B_acl_member'] failed to match LinkAuthId::KeriTls peer despite link.auth_identifier() == Some(\"B_acl_member\")!"
    );
}

// ============================================================================
// Part 5: Loop 2 Re-Attack & Mutation-Closing Adversarial Suite
// ============================================================================

/// Loop 2 Re-Attack 1: `max_connections = 1` (and `2`) vs `MAX_PENDING_HANDSHAKES = 128`
/// (`io/zenoh-links/zenoh-link-tls/src/unicast.rs`).
/// Concurrent handshakes must NEVER exceed `max_connections` permits while a pending or active
/// connection holds the permit(s), and 100% of permits must be restored upon timeout or close.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loop2_max_connections_1_and_2_never_exceed_permits_under_concurrent_handshake_storm() {
    for max_conns in [1usize, 2usize] {
        let mut router_cfg = session_config(
            "router",
            &["tls/127.0.0.1:0#tls_handshake_timeout_ms=350".to_owned()],
            &[],
        );
        router_cfg
            .insert_json5("transport/link/tls/max_connections", &max_conns.to_string())
            .unwrap();
        let router = zenoh::open(router_cfg)
            .with_programmatic_tls(programmatic_tls(
                &cluster_router(ROUTER_AID),
                Trust::AnyCarrier,
            ))
            .await
            .unwrap();

        let locator = router.bound_locators()[0].clone();
        let tcp_addr = locator.address().as_str().to_owned();
        let tls_endpoint = locator.to_string();

        // Occupy all `max_conns` permits with raw TCP sockets stalled mid-TLS-handshake.
        let mut stalled_holders = Vec::with_capacity(max_conns);
        for _ in 0..max_conns {
            stalled_holders.push(TcpStream::connect(&tcp_addr).await.unwrap());
        }
        sleep(Duration::from_millis(30)).await;

        // Fire 16 concurrent TLS 1.3 handshake attempts (`<< MAX_PENDING_HANDSHAKES = 128`):
        // EVERY ONE must be refused while the `max_conns` mid-handshake sockets hold the permits.
        let mut storm = tokio::task::JoinSet::new();
        for idx in 0..16 {
            let ep: EndPoint = locator.clone().into();
            storm.spawn(async move {
                let (tx, _rx) = flume::unbounded();
                let dialer =
                    LinkManagerUnicastTls::new(tx).with_programmatic_tls(programmatic_tls(
                        &cluster_member(&format!("B_storm_{idx}")),
                        Trust::nodes([ROUTER_AID]),
                    ));
                timeout(Duration::from_millis(180), dialer.new_link(ep)).await
            });
        }
        let mut admitted_during_saturated_handshakes = 0usize;
        while let Some(joined) = storm.join_next().await {
            if matches!(joined.unwrap(), Ok(Ok(_))) {
                admitted_during_saturated_handshakes += 1;
            }
        }
        assert_eq!(
            admitted_during_saturated_handshakes, 0,
            "max_connections={max_conns} allowed {admitted_during_saturated_handshakes} extra concurrent TLS handshakes via MAX_PENDING_HANDSHAKES!"
        );

        // Wait for all `max_conns` stalled sockets to time out (`tls_handshake_timeout_ms=350`)
        // and release 100% of their permits.
        for mut sock in stalled_holders {
            let mut buf = [0_u8; 16];
            let closed = timeout(Duration::from_secs(2), sock.read(&mut buf))
                .await
                .expect("stalled TLS socket did not time out");
            assert!(matches!(closed, Ok(0) | Err(_)));
        }
        sleep(Duration::from_millis(30)).await;

        // Verify 100% of `max_conns` permits were restored: connect `max_conns` live Zenoh clients.
        let mut live_clients = Vec::with_capacity(max_conns);
        for slot in 0..max_conns {
            let client = zenoh::open(session_config(
                "client",
                &[],
                std::slice::from_ref(&tls_endpoint),
            ))
            .with_programmatic_tls(programmatic_tls(
                &cluster_member(&format!("B_restored_{max_conns}_{slot}")),
                Trust::nodes([ROUTER_AID]),
            ))
            .await
            .unwrap_or_else(|e| {
                panic!("permit {slot}/{max_conns} was not restored after stalled timeout: {e}")
            });
            live_clients.push(client);
        }
        assert_eq!(router.info().links().await.count(), max_conns);

        // While all `max_conns` permits are held by established links, a burst of 8 concurrent
        // legitimate dialers must ALL be refused without disturbing the live links.
        let mut overflow_burst = tokio::task::JoinSet::new();
        for idx in 0..8 {
            let ep = tls_endpoint.clone();
            overflow_burst.spawn(async move {
                let mut cfg = session_config("client", &[], &[ep]);
                cfg.insert_json5("connect/timeout_ms", "150").unwrap();
                zenoh::open(cfg)
                    .with_programmatic_tls(programmatic_tls(
                        &cluster_member(&format!("B_overflow_{idx}")),
                        Trust::nodes([ROUTER_AID]),
                    ))
                    .await
            });
        }
        while let Some(res) = overflow_burst.join_next().await {
            assert!(
                res.unwrap().is_err(),
                "overflow dialer succeeded while max_connections={max_conns} permits were full"
            );
        }
        assert_eq!(router.info().links().await.count(), max_conns);

        // Close 1 client and verify exactly 1 permit is freed and immediately reusable.
        let dropped = live_clients.pop().unwrap();
        dropped.close().await.unwrap();
        timeout(IO_TIMEOUT, async {
            while router.info().links().await.count() != max_conns - 1 {
                sleep(SHORT_POLL).await;
            }
        })
        .await
        .unwrap();

        let replacement = zenoh::open(session_config(
            "client",
            &[],
            std::slice::from_ref(&tls_endpoint),
        ))
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_replacement_after_close"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await
        .expect("closed link failed to restore permit");
        assert_eq!(router.info().links().await.count(), max_conns);

        replacement.close().await.unwrap();
        for c in live_clients {
            c.close().await.unwrap();
        }
        router.close().await.unwrap();
    }
}

/// Loop 2 Re-Attack 2: `TransportUnicast` KERI Identity Pinning, Teardown Rollback, ZID Reuse,
/// and `TransportUnicastLowlatency` KERI `add_link` pinning + `delete()` permit release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loop2_transport_keri_pinning_rapid_same_zid_reconnect_impersonation_and_lowlatency_permits(
) {
    // --- Part A: Universal transport rapid same-ZID disconnect/reconnect vs active & teardown impersonation ---
    let mut router_cfg = session_config("router", &["tls/127.0.0.1:0".to_owned()], &[]);
    router_cfg
        .insert_json5("transport/link/tls/max_connections", "2")
        .unwrap();
    let router = open_authorizing_router_with_cfg(router_cfg).await;
    let endpoint: EndPoint = router.bound_locators()[0].clone().into();
    let reused_zid = ZenohIdProto::try_from([0x51, 0x52, 0x53, 0x54]).unwrap();

    for cycle in 0..5usize {
        let legit_mgr = TransportManager::builder()
            .zid(reused_zid)
            .whatami(WhatAmI::Client)
            .programmatic_tls(Some(programmatic_tls(
                &cluster_member("B_rapid_owner"),
                Trust::nodes([ROUTER_AID]),
            )))
            .build(Arc::new(DummyTransportEventHandler))
            .unwrap();

        let t_legit = legit_mgr
            .open_transport_unicast(endpoint.clone())
            .await
            .unwrap_or_else(|e| panic!("rapid same-ZID cycle {cycle} failed to open: {e}"));

        // Concurrent impersonation attempt claiming `reused_zid` with a different KERI identity
        // while `B_rapid_owner` is live on `router`: must fail and leave `B_rapid_owner` intact!
        if cycle == 2 {
            let impostor_mgr = TransportManager::builder()
                .zid(reused_zid)
                .whatami(WhatAmI::Client)
                .programmatic_tls(Some(programmatic_tls(
                    &cluster_member("B_rapid_impostor"),
                    Trust::nodes([ROUTER_AID]),
                )))
                .build(Arc::new(DummyTransportEventHandler))
                .unwrap();
            assert!(
                impostor_mgr
                    .open_transport_unicast(endpoint.clone())
                    .await
                    .is_err(),
                "impostor claiming live peer's ZID with different KERI identity was admitted!"
            );
            impostor_mgr.close().await;
            assert_eq!(
                peer_identities(&router).await,
                vec![Some(cluster_member("B_rapid_owner"))]
            );
        }

        t_legit.close().await.unwrap();
        legit_mgr.close().await;
        timeout(IO_TIMEOUT, async {
            while router.info().links().await.count() != 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    // Once `B_rapid_owner`'s transport is fully deleted, a rotated KERI identity reusing `reused_zid`
    // must establish a fresh transport cleanly without stale ZID pinning leftovers.
    let rotated_mgr = TransportManager::builder()
        .zid(reused_zid)
        .whatami(WhatAmI::Client)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_member("B_rapid_rotated"),
            Trust::nodes([ROUTER_AID]),
        )))
        .build(Arc::new(DummyTransportEventHandler))
        .unwrap();
    let t_rotated = rotated_mgr
        .open_transport_unicast(endpoint)
        .await
        .expect("fresh transport with rotated KERI identity after full close failed");
    assert_eq!(
        peer_identities(&router).await,
        vec![Some(cluster_member("B_rapid_rotated"))]
    );
    t_rotated.close().await.unwrap();
    rotated_mgr.close().await;
    router.close().await.unwrap();

    // --- Part B: Lowlatency transport KERI identity check & delete() permit release ---
    // B1: Under `max_connections = 2`, a same-ZID KERI impersonator on lowlatency transport is
    // rejected without harming the live owner or leaking the 2nd connection permit.
    let mut ll_listener_cfg = session_config("peer", &["tls/127.0.0.1:0".to_owned()], &[]);
    for (k, v) in [
        ("transport/unicast/lowlatency", "true"),
        ("transport/unicast/qos/enabled", "false"),
        ("transport/link/tls/max_connections", "2"),
    ] {
        ll_listener_cfg.insert_json5(k, v).unwrap();
    }
    let ll_listener = zenoh::open(ll_listener_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();
    let ll_ep: EndPoint = ll_listener.bound_locators()[0].clone().into();
    let ll_zid = ZenohIdProto::try_from([0x61, 0x62, 0x63, 0x64]).unwrap();

    let build_ll_mgr = |zid: ZenohIdProto, aid: &str| {
        TransportManager::builder()
            .zid(zid)
            .whatami(WhatAmI::Peer)
            .unicast(
                TransportManager::config_unicast()
                    .qos(false)
                    .lowlatency(true),
            )
            .programmatic_tls(Some(programmatic_tls(
                &cluster_member(aid),
                Trust::nodes([ROUTER_AID]),
            )))
            .build(Arc::new(DummyTransportEventHandler))
            .unwrap()
    };

    let ll_owner_mgr = build_ll_mgr(ll_zid, "B_ll_owner");
    let ll_owner_t = ll_owner_mgr
        .open_transport_unicast(ll_ep.clone())
        .await
        .unwrap();
    assert_eq!(
        peer_identities(&ll_listener).await,
        vec![Some(cluster_member("B_ll_owner"))]
    );

    let ll_impostor_mgr = build_ll_mgr(ll_zid, "B_ll_impostor");
    assert!(
        ll_impostor_mgr
            .open_transport_unicast(ll_ep.clone())
            .await
            .is_err(),
        "lowlatency transport failed to reject same-ZID peer with different KERI identity"
    );
    ll_impostor_mgr.close().await;
    assert_eq!(
        peer_identities(&ll_listener).await,
        vec![Some(cluster_member("B_ll_owner"))]
    );

    // Prove the rejected lowlatency impostor link released permit #2 of `max_connections = 2`.
    let ll_second_zid = ZenohIdProto::try_from([0x65, 0x66, 0x67, 0x68]).unwrap();
    let ll_second_mgr = build_ll_mgr(ll_second_zid, "B_ll_second");
    let ll_second_t = ll_second_mgr
        .open_transport_unicast(ll_ep)
        .await
        .expect("rejected lowlatency impostor leaked max_connections=2 permit");
    assert_eq!(ll_listener.info().links().await.count(), 2);

    ll_second_t.close().await.unwrap();
    ll_owner_t.close().await.unwrap();
    ll_second_mgr.close().await;
    ll_owner_mgr.close().await;
    ll_listener.close().await.unwrap();

    // B2: Under `max_connections = 1`, `TransportUnicastLowlatency::delete()` must `.take()` its
    // link and release the sole `OwnedSemaphorePermit` immediately upon close.
    let mut ll_single_cfg = session_config("peer", &["tls/127.0.0.1:0".to_owned()], &[]);
    for (k, v) in [
        ("transport/unicast/lowlatency", "true"),
        ("transport/unicast/qos/enabled", "false"),
        ("transport/link/tls/max_connections", "1"),
    ] {
        ll_single_cfg.insert_json5(k, v).unwrap();
    }
    let ll_single = zenoh::open(ll_single_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();
    let ll_single_ep: EndPoint = ll_single.bound_locators()[0].clone().into();

    let first_mgr = build_ll_mgr(ll_zid, "B_ll_slot_1");
    let first_t = first_mgr
        .open_transport_unicast(ll_single_ep.clone())
        .await
        .unwrap();
    let retained_handle = first_t.clone();

    // While `first_t` is open, `max_connections = 1` refuses a 2nd lowlatency peer.
    let blocked_mgr = build_ll_mgr(ll_second_zid, "B_ll_blocked");
    assert!(
        timeout(
            Duration::from_millis(250),
            blocked_mgr.open_transport_unicast(ll_single_ep.clone())
        )
        .await
        .is_or_err_refused(),
        "max_connections=1 must refuse 2nd concurrent lowlatency peer"
    );
    blocked_mgr.close().await;

    // Close `first_t` while intentionally holding `retained_handle` in scope, then verify
    // `delete()` released the sole permit on `ll_single` so `next_mgr` connects immediately!
    first_t.close().await.unwrap();
    first_mgr.close().await;
    timeout(IO_TIMEOUT, async {
        while ll_single.info().links().await.count() != 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let next_mgr = build_ll_mgr(ll_zid, "B_ll_slot_2");
    let next_t = next_mgr
        .open_transport_unicast(ll_single_ep)
        .await
        .expect("TransportUnicastLowlatency::delete() leaked max_connections=1 permit!");
    assert_eq!(
        peer_identities(&ll_single).await,
        vec![Some(cluster_member("B_ll_slot_2"))]
    );
    drop(retained_handle);

    next_t.close().await.unwrap();
    next_mgr.close().await;
    ll_single.close().await.unwrap();
}

trait TimeoutResultExt {
    fn is_or_err_refused(&self) -> bool;
}

impl<T, E> TimeoutResultExt for Result<Result<T, E>, tokio::time::error::Elapsed> {
    fn is_or_err_refused(&self) -> bool {
        !matches!(self, Ok(Ok(_)))
    }
}

/// Loop 2 Re-Attack 3: `WhatAmI` Ceiling + `OAM_LINKSTATE` Rejection vs Multi-Router Allow +
/// `FederatedPointToPoint` Zero-Transit Across Two Connected `Peer`s + Repeated North-Bound
/// `Interest { mode: Final }` Bursts on `Client` and `Peer` Nodes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loop2_whatami_ceiling_oam_rejection_federated_peer_zero_transit_and_interest_final_bursts()
{
    // --- 1. WhatAmI ceiling on inbound & outbound handshakes ---
    let auth_router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let router_ep = auth_router.bound_locators()[0].to_string();

    for (mode, impostor_id) in [
        ("router", cluster_member("B_member_claiming_router")),
        ("router", federated("B_fed_claiming_router")),
        ("peer", federated("B_fed_claiming_peer")),
    ] {
        let mut cfg = session_config(mode, &[], std::slice::from_ref(&router_ep));
        cfg.insert_json5("connect/timeout_ms", "400").unwrap();
        let res = zenoh::open(cfg)
            .with_programmatic_tls(programmatic_tls(&impostor_id, Trust::nodes([ROUTER_AID])))
            .await;
        assert!(
            res.is_err(),
            "scope {:?} claiming mode={mode:?} must be rejected at establishment",
            impostor_id.link_scope
        );
    }

    // Outbound ceiling (`open.rs`): a `WhatAmI::Peer` (`ClusterMember`) dialing a server whose
    // carrier only proves `FederatedPointToPoint` while claiming `WhatAmI::Router` must refuse `InitAck`!
    let fed_router_server = zenoh::open(session_config(
        "router",
        &["tls/127.0.0.1:0".to_owned()],
        &[],
    ))
    .with_programmatic_tls(programmatic_tls(
        &federated("B_fed_server"),
        Trust::AnyCarrier,
    ))
    .await
    .unwrap();
    let fed_server_ep = fed_router_server.bound_locators()[0].to_string();
    let mut dialing_peer_cfg = session_config("peer", &[], &[fed_server_ep]);
    dialing_peer_cfg
        .insert_json5("connect/timeout_ms", "400")
        .unwrap();
    assert!(
        zenoh::open(dialing_peer_cfg)
            .with_programmatic_tls(programmatic_tls(
                &cluster_member("B_dialing_peer"),
                Trust::AnyCarrier,
            ))
            .await
            .is_err(),
        "outbound Peer must reject server presenting FederatedPointToPoint carrier while claiming WhatAmI::Router"
    );
    fed_router_server.close().await.unwrap();
    auth_router.close().await.unwrap();

    // --- 2A. 3-ClusterRouter chain exchanges OAM_LINKSTATE (`Peer::may_send_link_state == true`) ---
    let r2 = zenoh::open(session_config(
        "router",
        &["tls/127.0.0.1:0".to_owned()],
        &[],
    ))
    .with_programmatic_tls(programmatic_tls(&cluster_router("B_r2"), Trust::AnyCarrier))
    .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
    .await
    .unwrap();
    let r2_ep = r2.bound_locators()[0].to_string();

    let r1 = zenoh::open(session_config("router", &[], std::slice::from_ref(&r2_ep)))
        .with_programmatic_tls(programmatic_tls(&cluster_router("B_r1"), Trust::AnyCarrier))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap();
    let r3 = zenoh::open(session_config("router", &[], std::slice::from_ref(&r2_ep)))
        .with_programmatic_tls(programmatic_tls(&cluster_router("B_r3"), Trust::AnyCarrier))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap();

    r3.declare_queryable("bombay/v1/mesh/node/B_r3/two_hop")
        .callback(|q: Query| {
            q.reply("bombay/v1/mesh/node/B_r3/two_hop", "two_hop_ok")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();

    let two_hop_ans = wait_until_served(&r1, "bombay/v1/mesh/node/B_r3/two_hop").await;
    assert_eq!(two_hop_ans[0].2, "two_hop_ok");
    for s in [r1, r3, r2] {
        s.close().await.unwrap();
    }

    // --- 2B. ClusterMember Peer OAM_LINKSTATE gossip is rejected (`Peer::may_send_link_state == false`) ---
    let gossip_peer_cfg = |listen: &[String], connect: &[String]| {
        let mut cfg = session_config("peer", listen, connect);
        cfg.insert_json5("scouting/gossip/enabled", "true").unwrap();
        cfg
    };
    let p3 = zenoh::open(gossip_peer_cfg(&["tls/127.0.0.1:0".to_owned()], &[]))
        .with_programmatic_tls(programmatic_tls(&cluster_member("B_p3"), Trust::AnyCarrier))
        .await
        .unwrap();
    let p3_ep = p3.bound_locators()[0].to_string();

    let p2 = zenoh::open(gossip_peer_cfg(&["tls/127.0.0.1:0".to_owned()], &[p3_ep]))
        .with_programmatic_tls(programmatic_tls(&cluster_member("B_p2"), Trust::AnyCarrier))
        .await
        .unwrap();
    let p2_ep = p2.bound_locators()[0].to_string();
    let p2_zid = p2.zid();
    let p3_zid = p3.zid();

    // `p1` enables BombayLinkAuthorizer: `p2` is only a `ClusterMember` (NOT `ClusterRouter`), so
    // `p1` must drop `p2`'s `OAM_LINKSTATE` gossip and NEVER autoconnect to `p3`!
    let p1 = zenoh::open(gossip_peer_cfg(&[], &[p2_ep]))
        .with_programmatic_tls(programmatic_tls(&cluster_member("B_p1"), Trust::AnyCarrier))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap();
    sleep(Duration::from_millis(250)).await;
    let p1_peers: Vec<_> = p1.info().peers_zid().await.collect();
    assert_eq!(
        p1_peers,
        vec![p2_zid],
        "authorizing Peer accepted OAM_LINKSTATE from ClusterMember B_p2 and discovered B_p3 ({p3_zid}): {p1_peers:?}"
    );
    for s in [p1, p2, p3] {
        s.close().await.unwrap();
    }

    // --- 3. FederatedPointToPoint zero-transit across two connected Peers (`peer_1 <-> peer_2`) ---
    let peer_1 = zenoh::open(session_config("peer", &["tls/127.0.0.1:0".to_owned()], &[]))
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_peer_1"),
            Trust::AnyCarrier,
        ))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap();
    let peer_1_ep = peer_1.bound_locators()[0].to_string();

    let peer_2 = zenoh::open(session_config(
        "peer",
        &[],
        std::slice::from_ref(&peer_1_ep),
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_member("B_peer_2"),
        Trust::nodes(["B_peer_1"]),
    ))
    .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
    .await
    .unwrap();

    peer_1
        .declare_queryable("bombay/v1/federated/node/B_peer_1/svc")
        .callback(|q: Query| {
            q.reply("bombay/v1/federated/node/B_peer_1/svc", "local_peer_1_fed")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();
    peer_2
        .declare_queryable("bombay/v1/federated/node/B_peer_2/svc")
        .callback(|q: Query| {
            q.reply(
                "bombay/v1/federated/node/B_peer_2/svc",
                "transited_peer_2_fed",
            )
            .wait()
            .unwrap();
        })
        .background()
        .await
        .unwrap();
    let _ = wait_until_served(&peer_1, "bombay/v1/federated/node/B_peer_2/svc").await;

    let peer_2_data_sub = peer_2.declare_subscriber("bombay/v1/**").await.unwrap();
    let peer_2_live_sub = peer_2
        .liveliness()
        .declare_subscriber("bombay/v1/**")
        .history(true)
        .await
        .unwrap();
    let sync_pub = peer_1
        .declare_publisher("bombay/v1/mesh/node/B_peer_1/sync")
        .await
        .unwrap();
    let sync_match = sync_pub.matching_listener().await.unwrap();
    timeout(IO_TIMEOUT, async {
        while !sync_match.recv_async().await.unwrap().matching() {}
    })
    .await
    .unwrap();

    let guest = zenoh::open(session_config(
        "client",
        &[],
        std::slice::from_ref(&peer_1_ep),
    ))
    .with_programmatic_tls(programmatic_tls(
        &federated("B_guest"),
        Trust::nodes(["B_peer_1"]),
    ))
    .await
    .unwrap();

    // Direct local federated query to `peer_1` is served.
    let direct_fed = wait_until_served(&guest, "bombay/v1/federated/node/B_peer_1/svc").await;
    assert_eq!(direct_fed[0].2, "local_peer_1_fed");

    // Hostile `FederatedPointToPoint` attempts across `peer_1 <-> peer_2`:
    // `DeclareSubscriber` (remote-only so `guest`'s own local `put` doesn't loop locally),
    // `Put`, `DeclareToken`, and foreign `Query` to `B_peer_2`.
    let guest_sub = guest
        .declare_subscriber("bombay/v1/federated/**")
        .allowed_origin(zenoh::sample::Locality::Remote)
        .await
        .unwrap();
    guest
        .put("bombay/v1/federated/node/B_peer_1/svc", "guest_forged_put")
        .await
        .unwrap();
    guest
        .put("bombay/v1/mesh/node/B_peer_1/state", "guest_forged_mesh")
        .await
        .unwrap();
    let _guest_tok = guest
        .liveliness()
        .declare_token("bombay/v1/federated/node/B_guest/alive")
        .await
        .unwrap();
    let foreign_peer_query = collect_replies(&guest, "bombay/v1/federated/node/B_peer_2/svc").await;

    // Ordered sentinels from `peer_1` to `peer_2` (and probing whether `guest_sub` leaked).
    peer_1
        .put(
            "bombay/v1/federated/node/B_peer_1/svc",
            "peer_1_legit_fed_pub",
        )
        .await
        .unwrap();
    let _peer_1_tok = peer_1
        .liveliness()
        .declare_token("bombay/v1/mesh/node/B_peer_1/alive")
        .await
        .unwrap();

    let first_data_on_peer_2 = timeout(IO_TIMEOUT, peer_2_data_sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    let first_tok_on_peer_2 = timeout(IO_TIMEOUT, peer_2_live_sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    let guest_leaked_sub = timeout(Duration::from_millis(150), guest_sub.recv_async()).await;

    assert_eq!(
        first_data_on_peer_2.payload().try_to_string().unwrap(),
        "peer_1_legit_fed_pub",
        "FederatedPointToPoint Put transited or polluted peer_1 <-> peer_2!"
    );
    assert_eq!(
        first_tok_on_peer_2.key_expr().as_str(),
        "bombay/v1/mesh/node/B_peer_1/alive",
        "FederatedPointToPoint DeclareToken transited peer_1 <-> peer_2!"
    );
    assert!(
        guest_leaked_sub.is_err(),
        "FederatedPointToPoint DeclareSubscriber received internal publications: {guest_leaked_sub:?}"
    );
    assert!(
        foreign_peer_query.is_empty(),
        "FederatedPointToPoint foreign Query transited peer_1 to peer_2: {foreign_peer_query:?}"
    );

    for s in [guest, peer_2, peer_1] {
        s.close().await.unwrap();
    }

    // --- 4. Repeated north-bound `Interest { mode: Final }` bursts on Client and Peer ---
    struct CaptureInbound {
        transports: Arc<Mutex<Vec<TransportUnicast>>>,
    }
    impl TransportEventHandler for CaptureInbound {
        fn new_unicast(
            &self,
            _peer: TransportPeer,
            transport: TransportUnicast,
        ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
            self.transports.lock().unwrap().push(transport);
            Ok(Arc::new(DummyTransportPeerEventHandler))
        }
        fn new_multicast(
            &self,
            _transport: zenoh_transport::multicast::TransportMulticast,
        ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
            Ok(Arc::new(DummyTransportMulticastEventHandler))
        }
    }

    // 4A: Burst of 24 north-bound `Interest { mode: Final }` frames into a `WhatAmI::Client`.
    let captured = Arc::new(Mutex::new(Vec::new()));
    let north_mgr = TransportManager::builder()
        .whatami(WhatAmI::Router)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        )))
        .build(Arc::new(CaptureInbound {
            transports: Arc::clone(&captured),
        }))
        .unwrap();
    let north_loc = north_mgr
        .add_listener_unicast(EndPoint::new("tls", "127.0.0.1:0", "", "").unwrap())
        .await
        .unwrap();
    let burst_client = zenoh::open(session_config("client", &[], &[north_loc.to_string()]))
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_burst_client"),
            Trust::nodes([ROUTER_AID]),
        ))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap();
    let to_client = timeout(IO_TIMEOUT, async {
        loop {
            if let Some(t) = captured.lock().unwrap().first().cloned() {
                return t;
            }
            sleep(SHORT_POLL).await;
        }
    })
    .await
    .unwrap();
    for id in 1..=24u32 {
        let mut msg = Interest {
            id,
            mode: InterestMode::Final,
            options: InterestOptions::ALL,
            wire_expr: None,
            ext_qos: interest::ext::QoSType::INTEREST,
            ext_tstamp: None,
            ext_nodeid: interest::ext::NodeIdType::DEFAULT,
        };
        to_client
            .schedule(NetworkMessageMut {
                body: NetworkBodyMut::Interest(&mut msg),
                reliability: Reliability::Reliable,
            })
            .unwrap();
    }
    sleep(Duration::from_millis(100)).await;
    let client_sub = burst_client
        .declare_subscriber("bombay/v1/mesh/topic/still_healthy")
        .await
        .unwrap();
    client_sub.undeclare().await.unwrap();
    north_mgr.close().await;
    burst_client.close().await.unwrap();

    // 4B: Burst of 24 north-bound `CurrentFuture` + `Final` frames into a `WhatAmI::Peer` gateway.
    let up_router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let up_ep = up_router.bound_locators()[0].to_string();
    let mut gw_cfg = session_config(
        "peer",
        &["tls/127.0.0.1:0".to_owned()],
        std::slice::from_ref(&up_ep),
    );
    gw_cfg
        .insert_json5(
            "gateway",
            r#"{"south": [{"filters": [{"modes": ["client"]}]}]}"#,
        )
        .unwrap();
    let gw_peer = zenoh::open(gw_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_burst_gw"),
            Trust::AnyCarrier,
        ))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap();
    let gw_loc = gw_peer.bound_locators()[0].clone();
    let south_c = zenoh::open(session_config("client", &[], &[gw_loc.to_string()]))
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_burst_south"),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();
    let shared_topic = "bombay/v1/mesh/topic/burst_shared";
    let south_sub = south_c.declare_subscriber(shared_topic).await.unwrap();
    let up_pub = up_router.declare_publisher(shared_topic).await.unwrap();
    let up_match = up_pub.matching_listener().await.unwrap();
    timeout(IO_TIMEOUT, async {
        while !up_match.recv_async().await.unwrap().matching() {}
    })
    .await
    .unwrap();

    let north_peer_mgr = TransportManager::builder()
        .whatami(WhatAmI::Peer)
        .programmatic_tls(Some(programmatic_tls(
            &cluster_member("B_north_burst_peer"),
            Trust::AnyCarrier,
        )))
        .build(Arc::new(DummyTransportEventHandler))
        .unwrap();
    let north_peer_t = north_peer_mgr
        .open_transport_unicast(gw_loc.into())
        .await
        .unwrap();
    for id in 100..124u32 {
        if id % 2 == 0 {
            let mut open_i = Interest {
                id,
                mode: InterestMode::CurrentFuture,
                options: InterestOptions::SUBSCRIBERS,
                wire_expr: Some(shared_topic.into()),
                ext_qos: interest::ext::QoSType::INTEREST,
                ext_tstamp: None,
                ext_nodeid: interest::ext::NodeIdType::DEFAULT,
            };
            north_peer_t
                .schedule(NetworkMessageMut {
                    body: NetworkBodyMut::Interest(&mut open_i),
                    reliability: Reliability::Reliable,
                })
                .unwrap();
        }
        let mut close_i = Interest {
            id,
            mode: InterestMode::Final,
            options: InterestOptions::SUBSCRIBERS,
            wire_expr: None,
            ext_qos: interest::ext::QoSType::INTEREST,
            ext_tstamp: None,
            ext_nodeid: interest::ext::NodeIdType::DEFAULT,
        };
        north_peer_t
            .schedule(NetworkMessageMut {
                body: NetworkBodyMut::Interest(&mut close_i),
                reliability: Reliability::Reliable,
            })
            .unwrap();
    }
    sleep(Duration::from_millis(120)).await;

    up_pub.put("survived_burst").await.unwrap();
    let delivered = timeout(IO_TIMEOUT, south_sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        delivered.payload().try_to_string().unwrap(),
        "survived_burst"
    );

    north_peer_mgr.close().await;
    for s in [south_c, gw_peer, up_router] {
        s.close().await.unwrap();
    }
}

/// Loop 2 Re-Attack 4: Orchestrator Endpoint Migration (`runtime/orchestrator.rs`) under
/// `max_connections = 2` with rapid failover -> recovery -> preferred switchback -> runtime update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loop2_orchestrator_migration_under_max_connections_2_rapid_failover_recovery_and_switchback(
) {
    // Reserve an address for the preferred primary router (initially offline).
    let reserved = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let primary_addr = reserved.local_addr().unwrap();
    let primary_ep = format!("tls/{primary_addr}");
    drop(reserved);

    let fallback_router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let fallback_ep = fallback_router.bound_locators()[0].to_string();

    let mut client_cfg = session_config("client", &[], &[primary_ep.clone(), fallback_ep.clone()]);
    for (k, v) in [
        ("transport/link/tls/max_connections", "2"),
        ("connect/timeout_ms", "-1"),
        ("connect/exit_on_failure", "false"),
    ] {
        client_cfg.insert_json5(k, v).unwrap();
    }
    let client = zenoh::open(client_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_member("B_mig_client"),
            Trust::nodes([ROUTER_AID]),
        ))
        .await
        .unwrap();
    let original_zid = client.zid();

    // Persistent client declarations that must survive every failover & switchback.
    client
        .declare_queryable("bombay/v1/mesh/node/B_mig_client/ping")
        .callback(|q: Query| {
            q.reply("bombay/v1/mesh/node/B_mig_client/ping", "client_alive")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();
    let client_sub = client
        .declare_subscriber("bombay/v1/mesh/topic/mig_broadcast")
        .await
        .unwrap();

    // Initially connected to `fallback_router` while `primary_ep` is offline.
    let _ = wait_until_served(&fallback_router, "bombay/v1/mesh/node/B_mig_client/ping").await;
    assert_eq!(
        client
            .reprobe_preferred_endpoints(Duration::from_millis(150))
            .await
            .unwrap(),
        EndpointReprobeOutcome::NoPreferredReachable {
            current: Some(fallback_ep.clone()),
        }
    );

    // 1. Bring `primary_router_1` online and switch to preferred under `max_connections = 2`.
    let primary_router_1 = open_authorizing_router_with_cfg(session_config(
        "router",
        std::slice::from_ref(&primary_ep),
        &[],
    ))
    .await;
    let outcome_1 = client
        .reprobe_preferred_endpoints(Duration::from_millis(500))
        .await
        .unwrap();
    assert_eq!(
        outcome_1,
        EndpointReprobeOutcome::Migrated {
            previous: Some(fallback_ep.clone()),
            selected: primary_ep.clone(),
        }
    );
    assert_eq!(client.zid(), original_zid);
    assert_eq!(client.info().links().await.count(), 1);
    assert_eq!(
        client
            .reprobe_preferred_endpoints(Duration::from_millis(200))
            .await
            .unwrap(),
        EndpointReprobeOutcome::AlreadyPreferred {
            endpoint: primary_ep.clone(),
        }
    );
    let _ = wait_until_served(&primary_router_1, "bombay/v1/mesh/node/B_mig_client/ping").await;

    // 2. Rapid failover: kill `primary_router_1` so background client reconnect fails over to `fallback_router`.
    primary_router_1.close().await.unwrap();
    let _ = wait_until_served(&fallback_router, "bombay/v1/mesh/node/B_mig_client/ping").await;
    assert_eq!(client.zid(), original_zid);
    assert_eq!(client.info().links().await.count(), 1);

    // 3. Recovery -> Preferred switchback: restart `primary_router_2` on `primary_ep` and reprobe.
    sleep(Duration::from_millis(40)).await;
    let primary_router_2 = open_authorizing_router_with_cfg(session_config(
        "router",
        std::slice::from_ref(&primary_ep),
        &[],
    ))
    .await;
    let outcome_2 = client
        .reprobe_preferred_endpoints(Duration::from_millis(500))
        .await
        .unwrap();
    assert_eq!(
        outcome_2,
        EndpointReprobeOutcome::Migrated {
            previous: Some(fallback_ep.clone()),
            selected: primary_ep.clone(),
        }
    );
    let _ = wait_until_served(&primary_router_2, "bombay/v1/mesh/node/B_mig_client/ping").await;

    // 4. Runtime `update_connect_endpoints` to a brand-new `third_router` under `max_connections = 2`.
    let third_router = open_authorizing_router(Arc::new(BombayLinkAuthorizer)).await;
    let third_ep = third_router.bound_locators()[0].to_string();
    let selected = client
        .update_connect_endpoints(
            vec![third_ep.clone(), fallback_ep.clone()],
            Duration::from_millis(500),
        )
        .await
        .unwrap();
    assert_eq!(selected, Some(third_ep));
    assert_eq!(client.zid(), original_zid);
    assert_eq!(client.info().links().await.count(), 1);

    let _ = wait_until_served(&third_router, "bombay/v1/mesh/node/B_mig_client/ping").await;
    let third_pub = third_router
        .declare_publisher("bombay/v1/mesh/topic/mig_broadcast")
        .await
        .unwrap();
    let third_match = third_pub.matching_listener().await.unwrap();
    timeout(IO_TIMEOUT, async {
        while !third_match.recv_async().await.unwrap().matching() {}
    })
    .await
    .unwrap();
    third_pub.put("after_4_migrations").await.unwrap();
    let got = timeout(IO_TIMEOUT, client_sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.payload().try_to_string().unwrap(), "after_4_migrations");

    for s in [client, third_router, primary_router_2, fallback_router] {
        s.close().await.unwrap();
    }
}

/// Loop 2 Mutant Closer: `AclEnforcer` + `InterceptorLinkWrapper` KERI TLS protocol & denial
/// boundaries (`zenoh/src/net/routing/interceptor/{access_control.rs, mod.rs}`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loop2_acl_enforcer_keri_tls_protocol_and_denial_boundaries() {
    let mut router_cfg = session_config("router", &["tls/127.0.0.1:0".to_owned()], &[]);
    router_cfg
        .insert_json5(
            "access_control",
            r#"{
                "enabled": true,
                "default_permission": "deny",
                "rules": [{
                    "id": "allow_keri_tls_subject",
                    "messages": ["put", "declare_subscriber", "query", "declare_queryable", "reply"],
                    "flows": ["ingress", "egress"],
                    "permission": "allow",
                    "key_exprs": ["acl/keri/**"]
                }],
                "subjects": [{
                    "id": "keri_tls_member",
                    "link_protocols": ["tls"],
                    "cert_common_names": ["B_acl_allowed"]
                }],
                "policies": [{
                    "rules": ["allow_keri_tls_subject"],
                    "subjects": ["keri_tls_member"]
                }]
            }"#,
        )
        .unwrap();

    let router = zenoh::open(router_cfg)
        .with_programmatic_tls(programmatic_tls(
            &cluster_router(ROUTER_AID),
            Trust::AnyCarrier,
        ))
        .await
        .unwrap();
    router
        .declare_queryable("acl/keri/secret")
        .callback(|q: Query| {
            q.reply("acl/keri/secret", "top_secret").wait().unwrap();
        })
        .background()
        .await
        .unwrap();
    let router_sub = router.declare_subscriber("acl/keri/**").await.unwrap();

    let endpoint = router.bound_locators()[0].to_string();
    let allowed_client = zenoh::open(session_config(
        "client",
        &[],
        std::slice::from_ref(&endpoint),
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_member("B_acl_allowed"),
        Trust::nodes([ROUTER_AID]),
    ))
    .await
    .unwrap();
    let outsider_client = zenoh::open(session_config(
        "client",
        &[],
        std::slice::from_ref(&endpoint),
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_member("B_acl_outsider"),
        Trust::nodes([ROUTER_AID]),
    ))
    .await
    .unwrap();

    // `B_acl_allowed` matches `link_protocols: ["tls"]` + `cert_common_names: ["B_acl_allowed"]`.
    let allowed_replies = collect_replies(&allowed_client, "acl/keri/secret").await;
    assert_eq!(allowed_replies.len(), 1);
    assert_eq!(allowed_replies[0].2, "top_secret");

    // `B_acl_outsider` must be DENIED both `Query` and `Put` by `AclEnforcer`!
    let outsider_replies = collect_replies(&outsider_client, "acl/keri/secret").await;
    assert!(
        outsider_replies.is_empty(),
        "AclEnforcer permitted unauthorized KERI peer B_acl_outsider to query: {outsider_replies:?}"
    );
    outsider_client
        .put("acl/keri/forged", "must_drop")
        .await
        .unwrap();
    allowed_client
        .put("acl/keri/legit", "allowed_pub")
        .await
        .unwrap();

    let first_pub = timeout(IO_TIMEOUT, router_sub.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first_pub.key_expr().as_str(),
        "acl/keri/legit",
        "AclEnforcer failed to block unauthorized KERI peer ingress Put!"
    );

    for s in [outsider_client, allowed_client, router] {
        s.close().await.unwrap();
    }
}

/// R3 Council Surgical Regression (`A1` Live OAM LinkState Authorization + `X3` Live Egress Cut
/// + `B-F6` `bombay/v1-ready/<runtime_id>` `ClusterMember` Ownership):
/// (a) A dynamic `LinkFrameAuthorizer` revoking an already-connected `ClusterRouter` drops
///     subsequent inbound `OAM` LinkState frames (`LinkFrameAction::LinkState`) AND cuts outbound
///     `Push` frames to the revoked peer (`allow_outbound -> false`) while unrevoked peers keep
///     receiving publications.
/// (b) A `ClusterMember` can declare its own `bombay/v1-ready/<own_runtime_id>` readiness
///     queryable, NEVER another node's `bombay/v1-ready/<other_zid>` or `bombay/v1-ready/*`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r3_council_a1_x3_bf6_live_oam_revocation_egress_cut_and_v1_ready_ownership() {
    #[derive(Clone)]
    struct DynamicRouterAndMeshAuthorizer {
        revoked_router_2: Arc<AtomicBool>,
        allowed_link_states: Arc<AtomicUsize>,
        refused_link_states: Arc<AtomicUsize>,
        refused_outbound: Arc<AtomicUsize>,
    }

    impl LinkFrameAuthorizer for DynamicRouterAndMeshAuthorizer {
        fn allow_inbound(
            &self,
            peer: Option<&VerifiedLinkIdentity>,
            action: LinkFrameAction,
            key_expr: &str,
        ) -> bool {
            let is_r2 = peer.is_some_and(|p| &*p.node_aid == "B_router_2");
            if is_r2 && self.revoked_router_2.load(Ordering::Acquire) {
                if action == LinkFrameAction::LinkState {
                    self.refused_link_states.fetch_add(1, Ordering::AcqRel);
                }
                return false;
            }
            let allowed = BombayLinkAuthorizer.allow_inbound(peer, action, key_expr);
            if action == LinkFrameAction::LinkState && is_r2 && allowed {
                self.allowed_link_states.fetch_add(1, Ordering::AcqRel);
            }
            allowed
        }

        fn allow_outbound(&self, peer: Option<&VerifiedLinkIdentity>) -> bool {
            if peer.is_some_and(|p| &*p.node_aid == "B_router_2")
                && self.revoked_router_2.load(Ordering::Acquire)
            {
                self.refused_outbound.fetch_add(1, Ordering::AcqRel);
                return false;
            }
            true
        }
    }

    let revoked_router_2 = Arc::new(AtomicBool::new(false));
    let allowed_link_states = Arc::new(AtomicUsize::new(0));
    let refused_link_states = Arc::new(AtomicUsize::new(0));
    let refused_outbound = Arc::new(AtomicUsize::new(0));
    let router_1 = open_authorizing_router(Arc::new(DynamicRouterAndMeshAuthorizer {
        revoked_router_2: Arc::clone(&revoked_router_2),
        allowed_link_states: Arc::clone(&allowed_link_states),
        refused_link_states: Arc::clone(&refused_link_states),
        refused_outbound: Arc::clone(&refused_outbound),
    }))
    .await;
    let r1_ep = router_1.bound_locators()[0].to_string();

    // Connect `router_2` (`ClusterRouter("B_router_2")`) and `peer_a` (`ClusterMember("B_peer_a")`)
    // directly to `router_1`.
    let router_2 = zenoh::open(session_config(
        "router",
        &["tls/127.0.0.1:0".to_owned()],
        std::slice::from_ref(&r1_ep),
    ))
    .with_programmatic_tls(programmatic_tls(
        &cluster_router("B_router_2"),
        Trust::AnyCarrier,
    ))
    .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
    .await
    .unwrap();
    let r2_ep = router_2.bound_locators()[0].to_string();
    let peer_a = open_cluster_client(&router_1, "B_peer_a").await;

    // Wait until `router_1` has processed `router_2`'s initial `OAM` LinkState frame.
    timeout(IO_TIMEOUT, async {
        loop {
            let known: Vec<_> = router_1.info().routers_zid().await.collect();
            if known.contains(&router_2.zid()) && allowed_link_states.load(Ordering::Acquire) >= 1 {
                break;
            }
            sleep(SHORT_POLL).await;
        }
    })
    .await
    .expect("router_1 must admit initial OAM LinkState from connected B_router_2");

    // Part (b) (`B-F6`): `peer_a` (`runtime_id = "rt-B_peer_a"`) tries to hijack
    // `bombay/v1-ready/rt-B_peer_b` and `bombay/v1-ready/*`, then declares its own
    // `bombay/v1-ready/rt-B_peer_a`.
    peer_a
        .declare_queryable("bombay/v1-ready/rt-B_peer_b")
        .callback(|q: Query| {
            let _ = q
                .reply("bombay/v1-ready/rt-B_peer_b", "hijacked_peer_b_ready")
                .wait();
        })
        .background()
        .await
        .unwrap();
    peer_a
        .declare_queryable("bombay/v1-ready/*")
        .callback(|q: Query| {
            let _ = q
                .reply("bombay/v1-ready/rt-B_any", "hijacked_wildcard_ready")
                .wait();
        })
        .background()
        .await
        .unwrap();
    peer_a
        .declare_queryable("bombay/v1-ready/rt-B_peer_a")
        .callback(|q: Query| {
            q.reply("bombay/v1-ready/rt-B_peer_a", "own_ready_ok")
                .wait()
                .unwrap();
        })
        .background()
        .await
        .unwrap();

    let own_ready = wait_until_served(&router_1, "bombay/v1-ready/rt-B_peer_a").await;
    assert_eq!(
        own_ready,
        vec![(
            "bombay/v1-ready/rt-B_peer_a".to_owned(),
            SampleKind::Put,
            "own_ready_ok".to_owned(),
        )]
    );
    assert_eq!(
        collect_replies(&router_1, "bombay/v1-ready/rt-B_peer_b").await,
        Vec::new(),
        "ClusterMember B_peer_a hijacked another node's bombay/v1-ready/rt-B_peer_b queryable!"
    );
    assert_eq!(
        collect_replies(&router_1, "bombay/v1-ready/rt-B_any").await,
        Vec::new(),
        "ClusterMember B_peer_a hijacked wildcard bombay/v1-ready/* queryable!"
    );

    // Part (a) (`A1` + `X3`): Establish topic subscribers on both `router_2` and `peer_a`,
    // verify pre-revocation delivery, then revoke `B_router_2` live on the open link.
    let topic = "bombay/v1/mesh/topic/r3_egress_cut";
    let sub_r2 = router_2.declare_subscriber(topic).await.unwrap();
    let sub_peer_a = peer_a.declare_subscriber(topic).await.unwrap();
    let pub_r1 = router_1.declare_publisher(topic).await.unwrap();
    let match_r1 = pub_r1.matching_listener().await.unwrap();
    timeout(IO_TIMEOUT, async {
        while !match_r1.recv_async().await.unwrap().matching() {}
    })
    .await
    .unwrap();

    // Confirm BOTH `router_2` and `peer_a` receive publications before revocation.
    timeout(IO_TIMEOUT, async {
        let mut got_r2 = false;
        let mut got_a = false;
        while !got_r2 || !got_a {
            pub_r1.put("before_revoke").await.unwrap();
            if !got_r2 {
                if let Ok(Ok(sample)) =
                    timeout(Duration::from_millis(40), sub_r2.recv_async()).await
                {
                    assert_eq!(sample.payload().try_to_string().unwrap(), "before_revoke");
                    got_r2 = true;
                }
            }
            if !got_a {
                if let Ok(Ok(sample)) =
                    timeout(Duration::from_millis(40), sub_peer_a.recv_async()).await
                {
                    assert_eq!(sample.payload().try_to_string().unwrap(), "before_revoke");
                    got_a = true;
                }
            }
        }
    })
    .await
    .unwrap();
    while sub_r2.try_recv().unwrap().is_some() {}
    while sub_peer_a.try_recv().unwrap().is_some() {}

    // Revoke `B_router_2` live!
    revoked_router_2.store(true, Ordering::Release);

    // Connect `router_3` to `router_2`, forcing `router_2` to transmit an updated `OAM` LinkState
    // frame over its already-open link to `router_1`.
    let router_3 = zenoh::open(session_config("router", &[], std::slice::from_ref(&r2_ep)))
        .with_programmatic_tls(programmatic_tls(
            &cluster_router("B_router_3"),
            Trust::AnyCarrier,
        ))
        .with_link_authorizer(Arc::new(BombayLinkAuthorizer))
        .await
        .unwrap();

    timeout(IO_TIMEOUT, async {
        while refused_link_states.load(Ordering::Acquire) == 0 {
            sleep(SHORT_POLL).await;
        }
    })
    .await
    .expect("revoked B_router_2 OAM LinkState must be intercepted and refused via LinkFrameAction::LinkState");

    let routers_after_revoke: Vec<_> = router_1.info().routers_zid().await.collect();
    assert!(
        !routers_after_revoke.contains(&router_3.zid()),
        "revoked B_router_2 injected router_3 into router_1 topology via OAM LinkState!"
    );

    // Publish on `router_1` after revoking `B_router_2`: `peer_a` MUST receive `"after_revoke_secret"`,
    // while outbound `Push` to `router_2` MUST be cut (`allow_outbound -> false`)!
    pub_r1.put("after_revoke_secret").await.unwrap();
    let post_a = timeout(IO_TIMEOUT, sub_peer_a.recv_async())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        post_a.payload().try_to_string().unwrap(),
        "after_revoke_secret"
    );
    assert!(
        timeout(Duration::from_millis(250), sub_r2.recv_async())
            .await
            .is_err(),
        "revoked B_router_2 still received outbound Push over open link!"
    );
    assert!(
        refused_outbound.load(Ordering::Acquire) >= 1,
        "egress interceptor must invoke allow_outbound and drop outbound frame to B_router_2"
    );

    for s in [router_3, peer_a, router_2, router_1] {
        s.close().await.unwrap();
    }
}
