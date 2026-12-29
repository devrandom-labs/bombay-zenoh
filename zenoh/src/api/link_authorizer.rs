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

//! Per-session authorization of the frames received over each link.

use zenoh_keyexpr::keyexpr;
use zenoh_link_commons::{VerifiedLinkIdentity, VerifiedLinkScope};

/// What a received frame asks this node to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LinkFrameAction {
    DeclareQueryable,
    /// Also covers an interest in the declarations of other nodes, liveliness included.
    DeclareSubscriber,
    DeclareToken,
    Put,
    Delete,
    Query,
    Reply,
    /// Topology link-state frames (`OAM`), which only a cluster router relays.
    LinkState,
}

/// Decides which received frames enter the routing tables of a session.
///
/// Set it with [`OpenBuilder::with_link_authorizer`](crate::session::OpenBuilder::with_link_authorizer).
pub trait LinkFrameAuthorizer: Send + Sync + 'static {
    /// Returns whether `peer` may perform `action` on `key_expr`. A refused frame is dropped.
    ///
    /// `peer` is `None` when the transport has no KERI identity. `key_expr` may contain
    /// wildcards; an interest without a key expression is reported as `**`. The answer is
    /// not cached, so it may change between two calls.
    fn allow_inbound(
        &self,
        peer: Option<&VerifiedLinkIdentity>,
        action: LinkFrameAction,
        key_expr: &str,
    ) -> bool;

    /// Returns whether this session may still send outbound data/control frames to `peer`
    /// over an already-open link. Defaults to `true`.
    fn allow_outbound(&self, _peer: Option<&VerifiedLinkIdentity>) -> bool {
        true
    }
}

/// Key expressions of the readiness probes, which every peer may query and answer.
const READINESS: &str = "bombay/v1-ready/*";
/// Key expressions below which a federated peer may query and answer single keys.
const FEDERATED: &str = "bombay/v1/federated/**";
/// The number of chunks before the `**` of [`FEDERATED`].
const FEDERATED_ROOT_CHUNKS: usize = 3;
/// Chunks that are followed by the AID of the node that owns the key.
const OWNER_MARKERS: [&str; 2] = ["node", "discover"];

/// The Bombay mesh policy: a node only speaks for its own AID.
///
/// - Every peer may query and answer `bombay/v1-ready/*`.
/// - Any other frame needs a verified peer.
/// - A federated peer may only query and answer keys below `bombay/v1/federated`, spelled out
///   without wildcards.
/// - A cluster member may query and subscribe to everything. It may serve, answer, put, delete
///   and declare tokens on `.../node/<aid>/...` and `.../discover/<aid>/...` only if `<aid>` is
///   its own. A wildcard that could stand for the AID of another node is refused.
/// - A cluster router relays for the whole mesh, so it may send every frame.
///
/// An unowned `node` or `discover` marker with no `<aid>` after it is refused; once `<aid>` has
/// named the owner, a trailing leaf segment may itself be a protocol or queue named `node` or
/// `discover`.
#[derive(Clone, Copy, Debug, Default)]
pub struct BombayLinkAuthorizer;

impl LinkFrameAuthorizer for BombayLinkAuthorizer {
    fn allow_inbound(
        &self,
        peer: Option<&VerifiedLinkIdentity>,
        action: LinkFrameAction,
        key_expr: &str,
    ) -> bool {
        use LinkFrameAction as Action;

        let Ok(key_expr) = keyexpr::new(key_expr) else {
            return false;
        };
        let probes = matches!(action, Action::Query | Action::Reply);
        if probes && is_within(READINESS, key_expr) {
            return true;
        }
        let Some(peer) = peer else {
            return false;
        };
        match (peer.link_scope, action) {
            (VerifiedLinkScope::FederatedPointToPoint, Action::Query | Action::Reply) => {
                names_federated_key(key_expr)
            }
            (VerifiedLinkScope::FederatedPointToPoint, _)
            | (VerifiedLinkScope::ClusterMember, Action::LinkState) => false,
            (
                VerifiedLinkScope::ClusterMember,
                Action::DeclareQueryable
                | Action::DeclareToken
                | Action::Put
                | Action::Delete
                | Action::Reply,
            ) => names_member_owned(key_expr, peer),
            (VerifiedLinkScope::ClusterMember, Action::DeclareSubscriber | Action::Query)
            | (VerifiedLinkScope::ClusterRouter, _) => true,
        }
    }
}

fn is_within(space: &str, key_expr: &keyexpr) -> bool {
    keyexpr::new(space).is_ok_and(|space| space.includes(key_expr))
}

fn is_intersecting(space: &str, key_expr: &keyexpr) -> bool {
    keyexpr::new(space).is_ok_and(|space| space.intersects(key_expr))
}

fn names_member_owned(key_expr: &keyexpr, peer: &VerifiedLinkIdentity) -> bool {
    if key_expr.as_str().starts_with("bombay/v1-ready") || is_intersecting(READINESS, key_expr) {
        return !key_expr.is_wild()
            && key_expr.as_str().strip_prefix("bombay/v1-ready/") == Some(&*peer.runtime_id);
    }
    names_only_owner(key_expr, &peer.node_aid)
}

fn names_federated_key(key_expr: &keyexpr) -> bool {
    if !is_within(FEDERATED, key_expr) || key_expr.is_wild() {
        return false;
    }
    let mut chunks = key_expr
        .as_str()
        .split('/')
        .skip(FEDERATED_ROOT_CHUNKS)
        .peekable();
    if chunks.peek().is_none() {
        return false;
    }
    let mut owner_named = false;
    while let Some(chunk) = chunks.next() {
        if !OWNER_MARKERS.contains(&chunk) {
            continue;
        }
        if owner_named {
            if chunks.peek().is_some() {
                return false;
            }
        } else {
            let Some(aid) = chunks.next() else {
                return false;
            };
            if OWNER_MARKERS.contains(&aid) {
                return false;
            }
            owner_named = true;
        }
    }
    true
}

fn names_only_owner(key_expr: &keyexpr, node_aid: &str) -> bool {
    let mut chunks = key_expr.as_str().split('/').peekable();
    // Once the owner is spelled out, wildcards and a trailing protocol or queue name only range
    // below its own AID.
    let mut owner_named = false;
    while let Some(chunk) = chunks.next() {
        let target = chunks.peek().copied();
        if OWNER_MARKERS.contains(&chunk) {
            match target {
                Some(target) if target == node_aid => {
                    chunks.next();
                    owner_named = true;
                }
                None if owner_named => {}
                Some(_) | None => return false,
            }
        } else if !owner_named && may_stand_for_marker(chunk) {
            let harmless = chunk != "**"
                && target.is_none_or(|next| next == node_aid || OWNER_MARKERS.contains(&next));
            if !harmless {
                return false;
            }
        }
    }
    true
}

fn may_stand_for_marker(chunk: &str) -> bool {
    OWNER_MARKERS
        .into_iter()
        .any(|marker| match (keyexpr::new(chunk), keyexpr::new(marker)) {
            (Ok(chunk), Ok(marker)) => chunk.intersects(marker),
            _ => true,
        })
}

#[cfg(test)]
mod tests {
    use zenoh_link_commons::{VerifiedLinkIdentity, VerifiedLinkScope};

    use super::{BombayLinkAuthorizer, LinkFrameAction, LinkFrameAuthorizer};

    const ACTIONS: [LinkFrameAction; 8] = [
        LinkFrameAction::DeclareQueryable,
        LinkFrameAction::DeclareSubscriber,
        LinkFrameAction::DeclareToken,
        LinkFrameAction::Put,
        LinkFrameAction::Delete,
        LinkFrameAction::Query,
        LinkFrameAction::Reply,
        LinkFrameAction::LinkState,
    ];

    const MEMBER_ACTIONS: [LinkFrameAction; 7] = [
        LinkFrameAction::DeclareQueryable,
        LinkFrameAction::DeclareSubscriber,
        LinkFrameAction::DeclareToken,
        LinkFrameAction::Put,
        LinkFrameAction::Delete,
        LinkFrameAction::Query,
        LinkFrameAction::Reply,
    ];

    fn peer(link_scope: VerifiedLinkScope) -> VerifiedLinkIdentity {
        VerifiedLinkIdentity {
            node_aid: "B_a".into(),
            runtime_id: "rt".into(),
            link_scope,
        }
    }

    /// The actions allowed on `key_expr`, in declaration order.
    fn allowed(peer: Option<&VerifiedLinkIdentity>, key_expr: &str) -> Vec<LinkFrameAction> {
        ACTIONS
            .into_iter()
            .filter(|action| BombayLinkAuthorizer.allow_inbound(peer, *action, key_expr))
            .collect()
    }

    #[test]
    fn peer_without_identity_only_probes_readiness() {
        let probes = [LinkFrameAction::Query, LinkFrameAction::Reply];
        assert!(BombayLinkAuthorizer.allow_outbound(None));
        assert_eq!(allowed(None, "bombay/v1-ready/B_b"), probes);
        assert_eq!(allowed(None, "bombay/v1-ready/*"), probes);
        for key_expr in [
            "bombay/v1-ready/**",
            "bombay/v1-ready",
            "bombay/v1-ready/B_b/extra",
            "bombay/*/B_b",
            "bombay/v1/federated/svc",
            "*",
            "**",
            "",
            "bombay//v1",
        ] {
            assert_eq!(allowed(None, key_expr), [], "{key_expr}");
        }
    }

    #[test]
    fn federated_peer_only_queries_the_federated_space() {
        let peer = peer(VerifiedLinkScope::FederatedPointToPoint);
        for key_expr in [
            "bombay/v1/federated/node/B_b/svc",
            "bombay/v1/federated/node/B_a/svc",
            "bombay/v1/federated/node/B_b/discover",
            "bombay/v1/federated/node/B_b/node",
            "bombay/v1/federated/discover/B_b/discover",
            "bombay/v1/federated/discover/B_b/node",
            "bombay/v1/federated/svc",
            "bombay/v1-ready/B_b",
        ] {
            assert_eq!(
                allowed(Some(&peer), key_expr),
                [LinkFrameAction::Query, LinkFrameAction::Reply],
                "{key_expr}"
            );
        }
        for key_expr in [
            "bombay/v1/mesh/node/B_b/internal",
            "bombay/v1/**",
            "bombay/v1/*/node/B_b/svc",
            "bombay/v1/federated",
            "bombay/v1/federated/**",
            "bombay/v1/federated/*",
            "bombay/v1/federated/node/*/svc",
            "bombay/v1/federated/node/B_$*/svc",
            "bombay/v1/federated/node",
            "bombay/v1/federated/discover",
            "bombay/v1/federated/node/discover",
            "bombay/v1/federated/discover/node",
            "bombay/v1/federated/svc/node",
            "bombay/v1/federated/svc/discover",
            "bombay/v1/federated/node/B_b/discover/B_c",
            "**",
        ] {
            assert_eq!(allowed(Some(&peer), key_expr), [], "{key_expr}");
        }
    }

    #[test]
    fn cluster_member_speaks_only_for_its_own_aid() {
        let peer = peer(VerifiedLinkScope::ClusterMember);
        assert!(BombayLinkAuthorizer.allow_outbound(Some(&peer)));
        for key_expr in [
            "bombay/v1-ready/rt",
            "bombay/v1/mesh/node/B_a/counter",
            "bombay/v1/mesh/node/B_a/**",
            "bombay/v1/mesh/node/B_a/discover",
            "bombay/v1/mesh/node/B_a/node",
            "bombay/v1/mesh/node/B_a/rt/discover",
            "bombay/v1/mesh/node/B_a/job/discover",
            "bombay/v1/mesh/node/B_a/job/node",
            "bombay/v1/mesh/discover/B_a/node",
            "bombay/v1/mesh/discover/B_a",
            "bombay/v1/mesh/discover/B_a/rt",
            "bombay/v1/*/node/B_a/counter",
            "bombay/v1/mesh/*/B_a",
            "bombay/v1/mesh/topic/news",
            "bombay/v1/mesh/topic/*",
            "bombay/v1/mesh/nodes/B_b",
            "*",
        ] {
            assert_eq!(allowed(Some(&peer), key_expr), MEMBER_ACTIONS, "{key_expr}");
        }
        for foreign_readiness in [
            "bombay/v1-ready/B_a",
            "bombay/v1-ready/B_b",
            "bombay/v1-ready/*",
        ] {
            assert_eq!(
                allowed(Some(&peer), foreign_readiness),
                [
                    LinkFrameAction::DeclareSubscriber,
                    LinkFrameAction::Query,
                    LinkFrameAction::Reply,
                ],
                "{foreign_readiness}"
            );
        }
        let wild_runtime = VerifiedLinkIdentity {
            node_aid: "B_a".into(),
            runtime_id: "*".into(),
            link_scope: VerifiedLinkScope::ClusterMember,
        };
        assert_eq!(
            allowed(Some(&wild_runtime), "bombay/v1-ready/*"),
            [
                LinkFrameAction::DeclareSubscriber,
                LinkFrameAction::Query,
                LinkFrameAction::Reply,
            ]
        );
        for key_expr in [
            "bombay/v1-ready",
            "bombay/v1-ready/**",
            "bombay/v1-ready/rt/extra",
            "bombay/v1-r$*/rt",
            "*/v1-ready/rt",
            "bombay/*/B_a",
            "bombay/v1/mesh/node/B_b/counter",
            "bombay/v1/mesh/node/B_b/discover",
            "bombay/v1/mesh/discover/B_b",
            "bombay/v1/mesh/discover/B_b/rt",
            "bombay/v1/mesh/node/B_a/discover/B_b",
            "bombay/v1/mesh/*/B_a/discover",
            "bombay/v1/mesh/node/*/counter",
            "bombay/v1/mesh/node/B_$*/counter",
            "bombay/v1/mesh/node/**",
            "bombay/v1/mesh/**",
            "bombay/v1/mesh/**/node/B_a/counter",
            "bombay/v1/mesh/*/B_b/counter",
            "bombay/v1/mesh/no$*/B_b",
            "bombay/v1/mesh/*/*/counter",
            "bombay/v1/mesh/node",
            "bombay/v1/mesh/discover",
            "node",
            "**",
        ] {
            assert_eq!(
                allowed(Some(&peer), key_expr),
                [LinkFrameAction::DeclareSubscriber, LinkFrameAction::Query],
                "{key_expr}"
            );
        }
    }

    #[test]
    fn cluster_router_relays_every_frame() {
        let peer = peer(VerifiedLinkScope::ClusterRouter);
        assert!(BombayLinkAuthorizer.allow_outbound(Some(&peer)));
        for key_expr in [
            "bombay/v1-ready/B_b",
            "bombay/v1/mesh/node/B_b/counter",
            "bombay/v1/mesh/node",
            "*",
            "**",
        ] {
            assert_eq!(allowed(Some(&peer), key_expr), ACTIONS, "{key_expr}");
        }
        assert_eq!(allowed(Some(&peer), "bombay//v1"), []);
    }
}
