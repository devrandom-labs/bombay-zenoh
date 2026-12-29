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

//! Enforces the session's [`LinkFrameAuthorizer`] on every frame received over a link.

use std::{any::Any, sync::Arc};

use zenoh_keyexpr::keyexpr;
use zenoh_link::{LinkAuthId, VerifiedLinkIdentity};
use zenoh_protocol::{
    network::{
        interest::InterestMode, Declare, DeclareBody, Interest, NetworkBodyMut, NetworkMessageMut,
        Push, Request, Response,
    },
    zenoh::{PushBody, RequestBody},
};
use zenoh_transport::{multicast::TransportMulticast, unicast::TransportUnicast};

use super::{
    EgressInterceptor, IngressInterceptor, InterceptorContext, InterceptorFactoryTrait,
    InterceptorTrait,
};
use crate::link::{LinkFrameAction, LinkFrameAuthorizer};

pub(crate) struct LinkAuthorizerFactory {
    authorizer: Arc<dyn LinkFrameAuthorizer>,
}

impl LinkAuthorizerFactory {
    pub(crate) fn new(authorizer: Arc<dyn LinkFrameAuthorizer>) -> Self {
        Self { authorizer }
    }

    fn ingress(&self, peer: Peer) -> IngressInterceptor {
        Box::new(LinkAuthorizerInterceptor {
            authorizer: Arc::clone(&self.authorizer),
            peer,
        })
    }

    fn egress(&self, peer: Peer) -> EgressInterceptor {
        Box::new(LinkEgressAuthorizerInterceptor {
            authorizer: Arc::clone(&self.authorizer),
            peer,
        })
    }
}

impl InterceptorFactoryTrait for LinkAuthorizerFactory {
    fn new_transport_unicast(
        &self,
        transport: &TransportUnicast,
    ) -> (Option<IngressInterceptor>, Option<EgressInterceptor>) {
        let peer = match transport.get_auth_ids() {
            Ok(auth_ids) => Peer::from(auth_ids.link_auth_ids().as_slice()),
            Err(e) => {
                tracing::debug!("No link identity, the transport is closed: {e}");
                Peer::Unauthenticated
            }
        };
        (Some(self.ingress(peer.clone())), Some(self.egress(peer)))
    }

    fn new_transport_multicast(
        &self,
        _transport: &TransportMulticast,
    ) -> Option<EgressInterceptor> {
        None
    }

    fn new_peer_multicast(&self, _transport: &TransportMulticast) -> Option<IngressInterceptor> {
        Some(self.ingress(Peer::Unauthenticated))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Peer {
    Verified(VerifiedLinkIdentity),
    Unauthenticated,
    /// The links of the transport do not all carry the same identity.
    Conflicting,
}

impl From<&[LinkAuthId]> for Peer {
    fn from(links: &[LinkAuthId]) -> Self {
        let Some(identity) = links.iter().find_map(LinkAuthId::keri_identity) else {
            return Self::Unauthenticated;
        };
        if links
            .iter()
            .all(|link| link.keri_identity() == Some(identity))
        {
            Self::Verified(identity.clone())
        } else {
            Self::Conflicting
        }
    }
}

struct LinkAuthorizerInterceptor {
    authorizer: Arc<dyn LinkFrameAuthorizer>,
    peer: Peer,
}

impl LinkAuthorizerInterceptor {
    fn allows(&self, action: LinkFrameAction, key_expr: &str) -> bool {
        let allowed = match &self.peer {
            Peer::Verified(identity) => {
                self.authorizer
                    .allow_inbound(Some(identity), action, key_expr)
            }
            Peer::Unauthenticated => self.authorizer.allow_inbound(None, action, key_expr),
            Peer::Conflicting => false,
        };
        if !allowed {
            tracing::debug!("Refused {action:?} on {key_expr} from {:?}", self.peer);
        }
        allowed
    }

    fn allows_undeclare(
        &self,
        action: LinkFrameAction,
        msg: &NetworkMessageMut,
        ctx: &dyn InterceptorContext,
    ) -> bool {
        ctx.full_keyexpr(msg)
            .is_none_or(|key_expr| self.allows(action, key_expr.as_str()))
    }
}

impl InterceptorTrait for LinkAuthorizerInterceptor {
    fn compute_keyexpr_cache(&self, _key_expr: &keyexpr) -> Option<Box<dyn Any + Send + Sync>> {
        // The authorizer may consult live state, such as revocations.
        None
    }

    fn intercept(&self, msg: &mut NetworkMessageMut, ctx: &mut dyn InterceptorContext) -> bool {
        let action = match &msg.body {
            NetworkBodyMut::Push(Push { payload, .. }) => match payload {
                PushBody::Put(_) => LinkFrameAction::Put,
                PushBody::Del(_) => LinkFrameAction::Delete,
            },
            NetworkBodyMut::Request(Request {
                payload: RequestBody::Query(_),
                ..
            }) => LinkFrameAction::Query,
            NetworkBodyMut::Response(Response { .. }) => LinkFrameAction::Reply,
            NetworkBodyMut::Interest(Interest {
                mode: InterestMode::Final,
                ..
            }) => return true,
            NetworkBodyMut::Interest(Interest {
                wire_expr: None, ..
            }) => return self.allows(LinkFrameAction::DeclareSubscriber, "**"),
            NetworkBodyMut::Interest(_) => LinkFrameAction::DeclareSubscriber,
            NetworkBodyMut::Declare(Declare { body, .. }) => match body {
                DeclareBody::DeclareSubscriber(_) => LinkFrameAction::DeclareSubscriber,
                DeclareBody::DeclareQueryable(_) => LinkFrameAction::DeclareQueryable,
                DeclareBody::DeclareToken(_) => LinkFrameAction::DeclareToken,
                // An undeclaration names its key only sometimes. Without one it can only
                // retract what this same peer declared.
                DeclareBody::UndeclareSubscriber(_) => {
                    return self.allows_undeclare(LinkFrameAction::DeclareSubscriber, msg, ctx)
                }
                DeclareBody::UndeclareQueryable(_) => {
                    return self.allows_undeclare(LinkFrameAction::DeclareQueryable, msg, ctx)
                }
                DeclareBody::UndeclareToken(_) => {
                    return self.allows_undeclare(LinkFrameAction::DeclareToken, msg, ctx)
                }
                DeclareBody::DeclareKeyExpr(_)
                | DeclareBody::UndeclareKeyExpr(_)
                | DeclareBody::DeclareFinal(_) => return true,
            },
            NetworkBodyMut::ResponseFinal(_) => return true,
            NetworkBodyMut::OAM(_) => return self.allows(LinkFrameAction::LinkState, "*"),
        };
        ctx.full_keyexpr(msg)
            .is_some_and(|key_expr| self.allows(action, key_expr.as_str()))
    }
}

struct LinkEgressAuthorizerInterceptor {
    authorizer: Arc<dyn LinkFrameAuthorizer>,
    peer: Peer,
}

impl LinkEgressAuthorizerInterceptor {
    fn allows(&self) -> bool {
        let allowed = match &self.peer {
            Peer::Verified(identity) => self.authorizer.allow_outbound(Some(identity)),
            Peer::Unauthenticated => self.authorizer.allow_outbound(None),
            Peer::Conflicting => false,
        };
        if !allowed {
            tracing::debug!("Refused outbound frame to {:?}", self.peer);
        }
        allowed
    }
}

impl InterceptorTrait for LinkEgressAuthorizerInterceptor {
    fn compute_keyexpr_cache(&self, _key_expr: &keyexpr) -> Option<Box<dyn Any + Send + Sync>> {
        // The authorizer may consult live state, such as revocations.
        None
    }

    fn intercept(&self, msg: &mut NetworkMessageMut, _ctx: &mut dyn InterceptorContext) -> bool {
        match &msg.body {
            NetworkBodyMut::ResponseFinal(_)
            | NetworkBodyMut::Interest(Interest {
                mode: InterestMode::Final,
                ..
            })
            | NetworkBodyMut::Declare(Declare {
                body:
                    DeclareBody::DeclareKeyExpr(_)
                    | DeclareBody::UndeclareKeyExpr(_)
                    | DeclareBody::DeclareFinal(_),
                ..
            }) => true,
            NetworkBodyMut::Push(_)
            | NetworkBodyMut::Request(_)
            | NetworkBodyMut::Response(_)
            | NetworkBodyMut::Declare(_)
            | NetworkBodyMut::Interest(_)
            | NetworkBodyMut::OAM(_) => self.allows(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use zenoh_link::{LinkAuthId, VerifiedLinkIdentity, VerifiedLinkScope};

    use super::{LinkAuthorizerInterceptor, LinkEgressAuthorizerInterceptor, Peer};
    use crate::link::{BombayLinkAuthorizer, LinkFrameAction, LinkFrameAuthorizer};

    fn identity(node_aid: &str, link_scope: VerifiedLinkScope) -> VerifiedLinkIdentity {
        VerifiedLinkIdentity {
            node_aid: node_aid.into(),
            runtime_id: "rt".into(),
            link_scope,
        }
    }

    fn keri(identity: &VerifiedLinkIdentity) -> LinkAuthId {
        LinkAuthId::KeriTls(identity.clone())
    }

    #[test]
    fn peer_is_verified_only_if_every_link_carries_the_same_identity() {
        let member = identity("B_a", VerifiedLinkScope::ClusterMember);
        let stranger = identity("B_b", VerifiedLinkScope::ClusterMember);
        let federated = identity("B_a", VerifiedLinkScope::FederatedPointToPoint);
        for (links, expected) in [
            (vec![], Peer::Unauthenticated),
            (vec![LinkAuthId::Tcp], Peer::Unauthenticated),
            (vec![keri(&member)], Peer::Verified(member.clone())),
            (
                vec![keri(&member), keri(&member)],
                Peer::Verified(member.clone()),
            ),
            (vec![keri(&member), keri(&stranger)], Peer::Conflicting),
            (vec![keri(&member), keri(&federated)], Peer::Conflicting),
            (vec![keri(&member), LinkAuthId::Tcp], Peer::Conflicting),
            (vec![LinkAuthId::Tcp, keri(&member)], Peer::Conflicting),
        ] {
            assert_eq!(Peer::from(links.as_slice()), expected, "{links:?}");
        }
    }

    #[test]
    fn only_an_authorized_cluster_router_may_send_link_states_and_conflicting_egress_is_refused() {
        let authorizer: Arc<dyn LinkFrameAuthorizer> = Arc::new(BombayLinkAuthorizer);
        for (peer, expected_link_state, expected_egress) in [
            (
                Peer::Verified(identity("B_a", VerifiedLinkScope::ClusterRouter)),
                true,
                true,
            ),
            (
                Peer::Verified(identity("B_a", VerifiedLinkScope::ClusterMember)),
                false,
                true,
            ),
            (
                Peer::Verified(identity("B_a", VerifiedLinkScope::FederatedPointToPoint)),
                false,
                true,
            ),
            (Peer::Unauthenticated, false, true),
            (Peer::Conflicting, false, false),
        ] {
            let ingress = LinkAuthorizerInterceptor {
                authorizer: Arc::clone(&authorizer),
                peer: peer.clone(),
            };
            let egress = LinkEgressAuthorizerInterceptor {
                authorizer: Arc::clone(&authorizer),
                peer: peer.clone(),
            };
            assert_eq!(
                ingress.allows(LinkFrameAction::LinkState, "*"),
                expected_link_state,
                "{peer:?}"
            );
            assert_eq!(egress.allows(), expected_egress, "{peer:?}");
        }
    }
}
