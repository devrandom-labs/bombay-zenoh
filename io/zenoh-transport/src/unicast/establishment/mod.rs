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
pub(crate) mod accept;
pub(super) mod cookie;
pub mod ext;
pub(crate) mod open;

use async_trait::async_trait;
use cookie::*;
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128,
};
use zenoh_link::{VerifiedLinkIdentity, VerifiedLinkScope};
use zenoh_protocol::{
    core::{Field, Resolution, WhatAmI, ZenohIdProto},
    transport::TransportSn,
};

use crate::common::seq_num;

/*************************************/
/*             TRAITS                */
/*************************************/
#[async_trait]
pub trait OpenFsm {
    type Error;

    type SendInitSynIn;
    type SendInitSynOut;
    async fn send_init_syn(
        self,
        input: Self::SendInitSynIn,
    ) -> Result<Self::SendInitSynOut, Self::Error>;

    type RecvInitAckIn;
    type RecvInitAckOut;
    async fn recv_init_ack(
        self,
        input: Self::RecvInitAckIn,
    ) -> Result<Self::RecvInitAckOut, Self::Error>;

    type SendOpenSynIn;
    type SendOpenSynOut;
    async fn send_open_syn(
        self,
        input: Self::SendOpenSynIn,
    ) -> Result<Self::SendOpenSynOut, Self::Error>;

    type RecvOpenAckIn;
    type RecvOpenAckOut;
    async fn recv_open_ack(
        self,
        input: Self::RecvOpenAckIn,
    ) -> Result<Self::RecvOpenAckOut, Self::Error>;
}

#[async_trait]
pub trait AcceptFsm {
    type Error;

    type RecvInitSynIn;
    type RecvInitSynOut;
    async fn recv_init_syn(
        self,
        input: Self::RecvInitSynIn,
    ) -> Result<Self::RecvInitSynOut, Self::Error>;

    type SendInitAckIn;
    type SendInitAckOut;
    async fn send_init_ack(
        self,
        input: Self::SendInitAckIn,
    ) -> Result<Self::SendInitAckOut, Self::Error>;

    type RecvOpenSynIn;
    type RecvOpenSynOut;
    async fn recv_open_syn(
        self,
        input: Self::RecvOpenSynIn,
    ) -> Result<Self::RecvOpenSynOut, Self::Error>;

    type SendOpenAckIn;
    type SendOpenAckOut;
    async fn send_open_ack(
        self,
        input: Self::SendOpenAckIn,
    ) -> Result<Self::SendOpenAckOut, Self::Error>;
}

/*************************************/
/*           FUNCTIONS               */
/*************************************/
/// Returns whether the peer of a link may take the role `whatami` in the routing graph.
///
/// A role is only a claim of the peer, while the scope of its link identity is proven. A peer
/// without such an identity is left to the other checks of the session.
fn may_act_as(identity: Option<&VerifiedLinkIdentity>, whatami: WhatAmI) -> bool {
    identity.is_none_or(|identity| match identity.link_scope {
        VerifiedLinkScope::ClusterRouter => true,
        VerifiedLinkScope::ClusterMember => !whatami.is_router(),
        VerifiedLinkScope::FederatedPointToPoint => whatami.is_client(),
    })
}

/// Returns whether `initial_sn` can be encoded with the negotiated resolution.
fn is_valid_initial_sn(initial_sn: TransportSn, resolution: Resolution) -> bool {
    initial_sn <= seq_num::get_mask(resolution.get(Field::FrameSN))
}

pub(super) fn compute_sn(
    zid1: ZenohIdProto,
    zid2: ZenohIdProto,
    resolution: Resolution,
) -> TransportSn {
    // Create a random yet deterministic initial_sn.
    // In case of multilink it's important that the same initial_sn is used for every connection attempt.
    // Instead of storing the state everywhere, we make sure that the we always compute the same initial_sn.
    let mut hasher = Shake128::default();
    hasher.update(&zid1.to_le_bytes()[..zid1.size()]);
    hasher.update(&zid2.to_le_bytes()[..zid2.size()]);
    let mut array = (0 as TransportSn).to_le_bytes();
    hasher.finalize_xof().read(&mut array);
    TransportSn::from_le_bytes(array) & seq_num::get_mask(resolution.get(Field::FrameSN))
}

#[cfg(test)]
mod tests {
    use zenoh_link::{VerifiedLinkIdentity, VerifiedLinkScope};
    use zenoh_protocol::core::{Bits, Field, Resolution, WhatAmI};

    use super::{is_valid_initial_sn, may_act_as};

    #[test]
    fn scope_of_the_identity_limits_the_role_of_the_peer() {
        let roles = [WhatAmI::Router, WhatAmI::Peer, WhatAmI::Client];
        for (link_scope, expected) in [
            (None, [true, true, true]),
            (Some(VerifiedLinkScope::ClusterRouter), [true, true, true]),
            (Some(VerifiedLinkScope::ClusterMember), [false, true, true]),
            (
                Some(VerifiedLinkScope::FederatedPointToPoint),
                [false, false, true],
            ),
        ] {
            let identity = link_scope.map(|link_scope| VerifiedLinkIdentity {
                node_aid: "B_a".into(),
                runtime_id: "rt".into(),
                link_scope,
            });
            assert_eq!(
                roles.map(|role| may_act_as(identity.as_ref(), role)),
                expected,
                "{link_scope:?}"
            );
        }
    }

    #[test]
    fn initial_sn_must_fit_the_negotiated_resolution() {
        for (bits, max) in [
            (Bits::U8, 0x7f),
            (Bits::U16, 0x3fff),
            (Bits::U32, 0x0fff_ffff),
        ] {
            let mut resolution = Resolution::default();
            resolution.set(Field::FrameSN, bits);
            assert_eq!(
                [0, 1, max - 1, max, max + 1, u32::MAX]
                    .map(|initial_sn| is_valid_initial_sn(initial_sn, resolution)),
                [true, true, true, true, false, false],
                "{bits:?}"
            );
        }
    }
}
