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
use std::{
    collections::{hash_map::Entry, HashMap},
    convert::TryInto,
    fmt, hint,
    mem::{self, ManuallyDrop},
    num::NonZeroUsize,
    ops::Deref,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, RwLock, RwLockReadGuard,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use futures::{
    future::{BoxFuture, Shared},
    FutureExt,
};
use itertools::Itertools;
use once_cell::sync::OnceCell;
use tokio::sync::{watch, Semaphore};
#[cfg(test)]
use tokio::task::JoinHandle;
use tracing::{error, info, span::EnteredSpan, trace, warn};
use uhlc::Timestamp;
#[cfg(feature = "internal")]
use uhlc::HLC;
use zenoh_collections::{IntHashMap, SingleOrVec};
use zenoh_config::{
    qos::{PublisherQoSConfList, PublisherQoSConfig},
    wrappers::ZenohId,
};
#[cfg(feature = "unstable")]
use zenoh_config::{wrappers::EntityGlobalId, GenericConfig};
use zenoh_core::{zconfigurable, zread, Resolve, ResolveClosure, Wait};
use zenoh_keyexpr::keyexpr_tree::{IKeyExprTree, IKeyExprTreeNode, KeBoxTree};
#[cfg(feature = "transport_tls")]
use zenoh_link::ProgrammaticTlsConfig;
use zenoh_protocol::{
    core::{
        key_expr::{keyexpr, OwnedKeyExpr},
        AtomicExprId, CongestionControl, EntityId, ExprId, Locator, Parameters, Reliability,
        WireExpr, ZenohIdProto, EMPTY_EXPR_ID,
    },
    network::{
        self,
        declare::{
            self, common::ext::WireExprType, queryable::ext::QueryableInfoType, Declare,
            DeclareBody, DeclareKeyExpr, DeclareQueryable, DeclareSubscriber, DeclareToken,
            SubscriberId, TokenId, UndeclareQueryable, UndeclareSubscriber, UndeclareToken,
        },
        ext,
        interest::{self, InterestId, InterestMode, InterestOptions},
        push, request, AtomicRequestId, DeclareFinal, Interest, Mapping, Push, Request, RequestId,
        Response, ResponseFinal, UndeclareKeyExpr,
    },
    zenoh::{
        query::{self, ext::QueryBodyType},
        Del, PushBody, Put, RequestBody, ResponseBody,
    },
};
use zenoh_result::ZResult;
#[cfg(feature = "shared-memory")]
use zenoh_shm::api::client_storage::ShmClientStorage;
use zenoh_task::TaskController;

use super::{
    builders::close::{CloseBuilder, Closeable, Closee},
    connectivity,
};
#[cfg(feature = "unstable")]
use crate::api::timestamp_stack::{push_ts_interception, TimestampInstrumentation, TimestampStack};
#[cfg(feature = "unstable")]
use crate::api::{
    cancellation::CancellationToken, sample::SourceInfo, selector::ZenohParameters,
    timestamp_stack::GetTimestampCallback,
};
#[cfg(feature = "internal")]
use crate::net::runtime::Runtime;
#[cfg(all(feature = "shared-memory", feature = "unstable"))]
use crate::net::runtime::ShmProviderState;
use crate::{
    api::{
        admin,
        builders::{
            publisher::{
                PublicationBuilderDelete, PublicationBuilderPut, PublisherBuilder,
                SessionDeleteBuilder, SessionPutBuilder,
            },
            querier::QuerierBuilder,
            query::SessionGetBuilder,
            queryable::QueryableBuilder,
            session::OpenBuilder,
            subscriber::SubscriberBuilder,
        },
        bytes::ZBytes,
        cancellation::{SyncGroup, SyncGroupNotifier},
        encoding::Encoding,
        handlers::{Callback, CallbackParameter, DefaultHandler},
        info::{Link, LinkEvent, SessionInfo, Transport, TransportEvent},
        key_expr::KeyExpr,
        liveliness::Liveliness,
        matching::{MatchingListenerState, MatchingStatus, MatchingStatusType},
        publisher::{Priority, PublisherState},
        querier::QuerierState,
        query::{
            ConsolidationMode, LivelinessQueryState, QueryConsolidation, QueryState, QueryTarget,
            Reply, ReplyKeyExpr,
        },
        queryable::{Query, QueryInner, QueryableState, ReplyPrimitives},
        sample::{Locality, QoS, Sample, SampleKind},
        selector::{Selector, REPLY_KEY_EXPR_ANY_SEL_PARAM},
        subscriber::{SubscriberKind, SubscriberState},
        Id,
    },
    link::LinkFrameAuthorizer,
    net::{
        primitives::Primitives,
        runtime::{GenericRuntime, RuntimeBuilder},
    },
    query::ReplyError,
    Config,
};

zconfigurable! {
    pub(crate) static ref API_DATA_RECEPTION_CHANNEL_SIZE: usize = 256;
    pub(crate) static ref API_QUERY_RECEPTION_CHANNEL_SIZE: usize = 256;
    pub(crate) static ref API_REPLY_EMISSION_CHANNEL_SIZE: usize = 256;
    pub(crate) static ref API_REPLY_RECEPTION_CHANNEL_SIZE: usize = 256;
}

pub(crate) struct TransportEventsListenerState {
    pub(crate) id: Id,
    pub(crate) callback: Callback<TransportEvent>,
}

impl fmt::Debug for TransportEventsListenerState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("TransportEventsListenerState")
            .field("id", &self.id)
            .finish()
    }
}

pub(crate) struct LinkEventsListenerState {
    pub(crate) id: Id,
    pub(crate) callback: Callback<LinkEvent>,
    pub(crate) transport: Option<Transport>,
}

impl fmt::Debug for LinkEventsListenerState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("LinkEventsListenerState")
            .field("id", &self.id)
            .field("transport", &self.transport)
            .finish()
    }
}

pub(crate) struct SessionState {
    pub(crate) primitives: Option<Arc<dyn Primitives>>,
    closing: Option<Shared<BoxFuture<'static, ()>>>,
    pub(crate) expr_id_counter: AtomicExprId, // @TODO: manage rollover and uniqueness
    pub(crate) qid_counter: AtomicRequestId,
    pub(crate) local_resources: IntHashMap<ExprId, LocalResource>,
    pub(crate) remote_resources: IntHashMap<ExprId, Resource>,
    pub(crate) remote_subscribers: HashMap<SubscriberId, KeyExpr<'static>>,
    pub(crate) publishers: HashMap<Id, PublisherState>,
    pub(crate) queriers: HashMap<Id, QuerierState>,
    pub(crate) remote_tokens: HashMap<TokenId, KeyExpr<'static>>,
    //pub(crate) publications: Vec<OwnedKeyExpr>,
    pub(crate) subscribers: HashMap<Id, Arc<SubscriberState>>,
    pub(crate) liveliness_subscribers: HashMap<Id, Arc<SubscriberState>>,
    pub(crate) queryables: HashMap<Id, Arc<QueryableState>>,
    pub(crate) remote_queryables: HashMap<Id, (KeyExpr<'static>, bool)>,
    matching_listeners: HashMap<Id, (watch::Sender<()>, Arc<MatchingListenerState>)>,
    pub(crate) transport_events_listeners: HashMap<Id, Arc<TransportEventsListenerState>>,
    pub(crate) link_events_listeners: HashMap<Id, Arc<LinkEventsListenerState>>,
    pub(crate) queries: HashMap<RequestId, QueryState>,
    pub(crate) liveliness_queries: HashMap<InterestId, LivelinessQueryState>,
    pub(crate) aggregated_subscribers: Vec<OwnedKeyExpr>,
    pub(crate) aggregated_publishers: Vec<OwnedKeyExpr>,
    pub(crate) publisher_qos_tree: KeBoxTree<PublisherQoSConfig>,
    span: tracing::span::Span,
}

impl SessionState {
    pub(crate) fn new(
        aggregated_subscribers: Vec<OwnedKeyExpr>,
        aggregated_publishers: Vec<OwnedKeyExpr>,
        publisher_qos_tree: KeBoxTree<PublisherQoSConfig>,
        runtime: &GenericRuntime,
    ) -> SessionState {
        SessionState {
            primitives: None,
            closing: None,
            expr_id_counter: AtomicExprId::new(1), // Note: start at 1 because 0 is reserved for NO_RESOURCE
            qid_counter: AtomicRequestId::new(0),
            local_resources: IntHashMap::new(),
            remote_resources: IntHashMap::new(),
            remote_subscribers: HashMap::new(),
            publishers: HashMap::new(),
            queriers: HashMap::new(),
            remote_tokens: HashMap::new(),
            //publications: Vec::new(),
            subscribers: HashMap::new(),
            liveliness_subscribers: HashMap::new(),
            queryables: HashMap::new(),
            remote_queryables: HashMap::new(),
            matching_listeners: HashMap::new(),
            transport_events_listeners: HashMap::new(),
            link_events_listeners: HashMap::new(),
            queries: HashMap::new(),
            liveliness_queries: HashMap::new(),
            aggregated_subscribers,
            aggregated_publishers,
            publisher_qos_tree,
            span: tracing::debug_span!("sess", zid = %ZenohIdProto::from(runtime.zid()).short()), // TODO(regions): include the face id
        }
    }
}

pub(crate) struct SpannedPrimitives {
    inner: Arc<dyn Primitives>,
    _span: EnteredSpan,
}

impl Deref for SpannedPrimitives {
    type Target = Arc<dyn Primitives>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl SpannedPrimitives {
    pub(crate) fn into_primitives(self) -> Arc<dyn Primitives> {
        self.inner
    }
}

impl SessionState {
    fn notify_matching_listeners(&self, key_expr: &KeyExpr, match_type: MatchingStatusType) {
        for (refresh, listener) in self.matching_listeners.values() {
            if listener.is_matching(key_expr, match_type) {
                let _no_receiver = refresh.send(());
            }
        }
    }

    #[inline]
    pub(crate) fn primitives(&self) -> ZResult<SpannedPrimitives> {
        let primitives = self
            .primitives
            .as_ref()
            .cloned()
            .ok_or(SessionClosedError)?;

        Ok(SpannedPrimitives {
            inner: primitives,
            _span: self.span.clone().entered(),
        })
    }

    #[inline]
    fn get_local_res(&self, id: &ExprId) -> Option<&Resource> {
        Some(&self.local_resources.get(id)?.resource)
    }

    #[inline]
    fn get_remote_res(&self, id: &ExprId, mapping: Mapping) -> Option<&Resource> {
        match mapping {
            Mapping::Receiver => Some(&self.local_resources.get(id)?.resource),
            Mapping::Sender => self.remote_resources.get(id),
        }
    }

    #[inline]
    fn get_res(&self, id: &ExprId, mapping: Mapping, local: bool) -> Option<&Resource> {
        if local {
            self.get_local_res(id)
        } else {
            self.get_remote_res(id, mapping)
        }
    }

    pub(crate) fn remote_key_to_expr<'a>(&'a self, key_expr: &'a WireExpr) -> ZResult<KeyExpr<'a>> {
        if key_expr.scope == EMPTY_EXPR_ID {
            Ok(unsafe { keyexpr::from_str_unchecked(key_expr.suffix.as_ref()) }.into())
        } else if key_expr.suffix.is_empty() {
            match self.get_remote_res(&key_expr.scope, key_expr.mapping) {
                Some(Resource::Node(ResourceNode { key_expr, .. })) => Ok(key_expr.into()),
                Some(Resource::Prefix { prefix }) => bail!(
                    "Received {:?}, where {} is `{}`, which isn't a valid key expression",
                    key_expr,
                    key_expr.scope,
                    prefix
                ),
                None => bail!("Remote resource {} not found", key_expr.scope),
            }
        } else {
            [
                match self.get_remote_res(&key_expr.scope, key_expr.mapping) {
                    Some(Resource::Node(ResourceNode { key_expr, .. })) => key_expr.as_str(),
                    Some(Resource::Prefix { prefix }) => prefix.as_ref(),
                    None => bail!("Remote resource {} not found", key_expr.scope),
                },
                key_expr.suffix.as_ref(),
            ]
            .concat()
            .try_into()
        }
    }

    pub(crate) fn local_wireexpr_to_expr<'a>(
        &'a self,
        key_expr: &'a WireExpr,
    ) -> ZResult<KeyExpr<'a>> {
        if key_expr.scope == EMPTY_EXPR_ID {
            key_expr.suffix.as_ref().try_into()
        } else if key_expr.suffix.is_empty() {
            match self.get_local_res(&key_expr.scope) {
                Some(Resource::Node(ResourceNode { key_expr, .. })) => Ok(key_expr.into()),
                Some(Resource::Prefix { prefix }) => bail!(
                    "Received {:?}, where {} is `{}`, which isn't a valid key expression",
                    key_expr,
                    key_expr.scope,
                    prefix
                ),
                None => bail!("Remote resource {} not found", key_expr.scope),
            }
        } else {
            [
                match self.get_local_res(&key_expr.scope) {
                    Some(Resource::Node(ResourceNode { key_expr, .. })) => key_expr.as_str(),
                    Some(Resource::Prefix { prefix }) => prefix.as_ref(),
                    None => bail!("Remote resource {} not found", key_expr.scope),
                },
                key_expr.suffix.as_ref(),
            ]
            .concat()
            .try_into()
        }
    }

    pub(crate) fn wireexpr_to_keyexpr<'a>(
        &'a self,
        key_expr: &'a WireExpr,
        local: bool,
    ) -> ZResult<KeyExpr<'a>> {
        if local {
            self.local_wireexpr_to_expr(key_expr)
        } else {
            self.remote_key_to_expr(key_expr)
        }
    }

    pub(crate) fn subscribers(&self, kind: SubscriberKind) -> &HashMap<Id, Arc<SubscriberState>> {
        match kind {
            SubscriberKind::Subscriber => &self.subscribers,
            SubscriberKind::LivelinessSubscriber => &self.liveliness_subscribers,
        }
    }

    pub(crate) fn subscribers_mut(
        &mut self,
        kind: SubscriberKind,
    ) -> &mut HashMap<Id, Arc<SubscriberState>> {
        match kind {
            SubscriberKind::Subscriber => &mut self.subscribers,
            SubscriberKind::LivelinessSubscriber => &mut self.liveliness_subscribers,
        }
    }

    fn register_querier<'a>(
        &mut self,
        id: EntityId,
        key_expr: &'a KeyExpr,
        destination: Locality,
    ) -> Option<KeyExpr<'a>> {
        let mut querier_state = QuerierState {
            id,
            remote_id: id,
            key_expr: key_expr.clone().into_owned(),
            destination,
        };

        let declared_querier =
            (destination != Locality::SessionLocal)
                .then(|| {
                    if let Some(twin_querier) = self.queriers.values().find(|p| {
                        p.destination != Locality::SessionLocal && &p.key_expr == key_expr
                    }) {
                        querier_state.remote_id = twin_querier.remote_id;
                        None
                    } else {
                        Some(key_expr.clone())
                    }
                })
                .flatten();
        self.queriers.insert(id, querier_state);
        declared_querier
    }

    fn register_subscriber<'a>(
        &mut self,
        id: EntityId,
        key_expr: &'a KeyExpr,
        origin: Locality,
        callback: Callback<Sample>,
    ) -> (Arc<SubscriberState>, Option<KeyExpr<'a>>) {
        let mut sub_state = SubscriberState {
            id,
            remote_id: id,
            key_expr: key_expr.clone().into_owned(),
            origin,
            callback,
            history: false,
        };

        let declared_sub = origin != Locality::SessionLocal;

        let declared_sub = declared_sub
            .then(|| {
                match self
                    .aggregated_subscribers
                    .iter()
                    .find(|s| s.includes(key_expr))
                {
                    Some(join_sub) => {
                        if let Some(joined_sub) = self
                            .subscribers(SubscriberKind::Subscriber)
                            .values()
                            .find(|s| {
                                s.origin != Locality::SessionLocal && join_sub.includes(&s.key_expr)
                            })
                        {
                            sub_state.remote_id = joined_sub.remote_id;
                            None
                        } else {
                            Some(join_sub.clone().into())
                        }
                    }
                    None => {
                        if let Some(twin_sub) = self
                            .subscribers(SubscriberKind::Subscriber)
                            .values()
                            .find(|s| s.origin != Locality::SessionLocal && s.key_expr == *key_expr)
                        {
                            sub_state.remote_id = twin_sub.remote_id;
                            None
                        } else {
                            Some(key_expr.clone())
                        }
                    }
                }
            })
            .flatten();

        let sub_state = Arc::new(sub_state);

        self.subscribers_mut(SubscriberKind::Subscriber)
            .insert(sub_state.id, sub_state.clone());
        for res in self
            .local_resources
            .values_mut()
            .filter_map(LocalResource::as_node_mut)
        {
            if key_expr.intersects(&res.key_expr) {
                res.subscribers_mut(SubscriberKind::Subscriber)
                    .push(sub_state.clone());
            }
        }
        for res in self
            .remote_resources
            .values_mut()
            .filter_map(Resource::as_node_mut)
        {
            if key_expr.intersects(&res.key_expr) {
                res.subscribers_mut(SubscriberKind::Subscriber)
                    .push(sub_state.clone());
            }
        }

        (sub_state, declared_sub)
    }

    #[inline(always)]
    fn subscriber_callbacks(
        &self,
        local: bool,
        kind: SubscriberKind,
        wire_expr: &WireExpr,
        historical: bool,
    ) -> SubscriberCallbacks {
        let mut callbacks = SingleOrVec::empty();
        if wire_expr.suffix.is_empty() {
            match self.get_res(&wire_expr.scope, wire_expr.mapping, local) {
                Some(Resource::Node(res)) => {
                    for sub in res.subscribers(kind).iter() {
                        if (sub.origin == Locality::Any
                            || (local == (sub.origin == Locality::SessionLocal)))
                            && (!historical || sub.history)
                        {
                            callbacks.push((sub.callback.clone(), res.key_expr.clone().into()));
                        }
                    }
                }
                Some(Resource::Prefix { prefix }) => {
                    error!("Received Data for `{prefix}`, which isn't a key expression");
                    return SubscriberCallbacks::default();
                }
                None => {
                    error!("Received Data for unknown expr_id: {}", wire_expr.scope);
                    return SubscriberCallbacks::default();
                }
            }
        } else {
            match self.wireexpr_to_keyexpr(wire_expr, local) {
                Ok(key_expr) => {
                    for sub in self.subscribers(kind).values() {
                        if (sub.origin == Locality::Any
                            || (local == (sub.origin == Locality::SessionLocal)))
                            && (!historical || sub.history)
                            && key_expr.intersects(&sub.key_expr)
                        {
                            callbacks.push((sub.callback.clone(), key_expr.clone().into_owned()));
                        }
                    }
                }
                Err(err) => {
                    error!("Received Data for unknown key_expr: {err}");
                    return SubscriberCallbacks::default();
                }
            }
        }
        SubscriberCallbacks(callbacks)
    }
}

impl fmt::Debug for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "SessionState{{ subscribers: {}, liveliness_subscribers: {} }}",
            self.subscribers.len(),
            self.liveliness_subscribers.len()
        )
    }
}

#[derive(Default)]
struct SubscriberCallbacks(SingleOrVec<(Callback<Sample>, KeyExpr<'static>)>);

impl SubscriberCallbacks {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[inline(always)]
    fn call(
        self,
        consume: bool,
        qos: push::ext::QoSType,
        msg: &mut PushBody,
        #[cfg(feature = "unstable")] reliability: Reliability,
        #[cfg(feature = "unstable")] timestamp_stack: Option<
            zenoh_protocol::network::timestamp_stack::TimestampStack,
        >,
    ) {
        let zenoh_collections::single_or_vec::IntoIter { drain, last } = self.0.into_iter();
        for (cb, key_expr) in drain {
            #[cfg(feature = "unstable")]
            cb.call_with_message((
                key_expr,
                qos,
                &mut msg.clone(),
                reliability,
                timestamp_stack.clone(),
            ));
            #[cfg(not(feature = "unstable"))]
            cb.call_with_message((key_expr, qos, &mut msg.clone()));
        }
        if let Some((cb, key_expr)) = last {
            let mut msg = &mut *msg;
            let mut msg_clone;
            if !consume {
                msg_clone = msg.clone();
                msg = &mut msg_clone;
            }
            #[cfg(feature = "unstable")]
            cb.call_with_message((key_expr, qos, msg, reliability, timestamp_stack));
            #[cfg(not(feature = "unstable"))]
            cb.call_with_message((key_expr, qos, msg));
        }
    }
}

pub(crate) struct ResourceNode {
    pub(crate) key_expr: OwnedKeyExpr,
    pub(crate) subscribers: Vec<Arc<SubscriberState>>,
    pub(crate) liveliness_subscribers: Vec<Arc<SubscriberState>>,
}

impl ResourceNode {
    pub(crate) fn new(key_expr: OwnedKeyExpr) -> Self {
        Self {
            key_expr,
            subscribers: Vec::new(),
            liveliness_subscribers: Vec::new(),
        }
    }

    pub(crate) fn subscribers(&self, kind: SubscriberKind) -> &Vec<Arc<SubscriberState>> {
        match kind {
            SubscriberKind::Subscriber => &self.subscribers,
            SubscriberKind::LivelinessSubscriber => &self.liveliness_subscribers,
        }
    }

    pub(crate) fn subscribers_mut(
        &mut self,
        kind: SubscriberKind,
    ) -> &mut Vec<Arc<SubscriberState>> {
        match kind {
            SubscriberKind::Subscriber => &mut self.subscribers,
            SubscriberKind::LivelinessSubscriber => &mut self.liveliness_subscribers,
        }
    }
}

pub(crate) enum Resource {
    Prefix { prefix: Box<str> },
    Node(ResourceNode),
}

impl Resource {
    pub(crate) fn new(name: Box<str>) -> Self {
        if keyexpr::new(name.as_ref()).is_ok() {
            Self::for_keyexpr(unsafe { OwnedKeyExpr::from_boxed_str_unchecked(name) })
        } else {
            Self::Prefix { prefix: name }
        }
    }
    pub(crate) fn for_keyexpr(key_expr: OwnedKeyExpr) -> Self {
        Self::Node(ResourceNode::new(key_expr))
    }
    pub(crate) fn name(&self) -> &str {
        match self {
            Resource::Prefix { prefix } => prefix.as_ref(),
            Resource::Node(ResourceNode { key_expr, .. }) => key_expr.as_str(),
        }
    }
    pub(crate) fn as_node_mut(&mut self) -> Option<&mut ResourceNode> {
        match self {
            Resource::Prefix { .. } => None,
            Resource::Node(node) => Some(node),
        }
    }
}

pub(crate) struct LocalResource {
    resource: Resource,
    declared: bool,
    count: usize,
}

impl LocalResource {
    pub(crate) fn as_node_mut(&mut self) -> Option<&mut ResourceNode> {
        self.resource.as_node_mut()
    }
}

/// A trait implemented by types that can be undeclared.
pub trait UndeclarableSealed<S> {
    type Undeclaration: Resolve<ZResult<()>> + Send;
    fn undeclare_inner(self, session: S) -> Self::Undeclaration;
}

impl<'a, T> UndeclarableSealed<&'a Session> for T
where
    T: UndeclarableSealed<()>,
{
    type Undeclaration = <T as UndeclarableSealed<()>>::Undeclaration;

    fn undeclare_inner(self, _session: &'a Session) -> Self::Undeclaration {
        self.undeclare_inner(())
    }
}

// NOTE: `UndeclarableInner` is only pub(crate) to hide the `undeclare_inner` method. So we don't
// care about the `private_bounds` lint in this particular case.
#[allow(private_bounds)]
/// A trait implemented by types that can be undeclared.
pub trait Undeclarable<S = ()>: UndeclarableSealed<S> {}

impl<T, S> Undeclarable<S> for T where T: UndeclarableSealed<S> {}

#[allow(dead_code)] // to allow using `id` with `unstable` feature
pub(crate) struct SessionInner {
    /// See [`WeakSession`] doc
    strong_counter: AtomicUsize,
    runtime: GenericRuntime,
    state: RwLock<SessionState>,
    id: EntityId,
    task_controller: TaskController,
    face_id: OnceCell<usize>,
    pub(crate) callbacks_drop_sync_group: SyncGroup,
    query_capacity: Option<Arc<Semaphore>>,
    #[cfg(test)]
    query_timeout_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl fmt::Debug for SessionInner {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.runtime.zid())
            .finish()
    }
}

/// The [`Session`] is the main component of Zenoh. It holds the zenoh runtime object,
/// which maintains the state of the connection of the node to the Zenoh network.
///
/// The session allows declaring other zenoh entities like publishers, subscribers, queriers, queryables, etc.
/// and keeps them functioning. Closing the session will close all associated entities.
///
/// The session is cloneable so it's easy to share it between tasks and threads. Each clone of the
/// session is an `Arc` to the internal session object, so cloning is cheap and fast.
///
/// A Zenoh session is instantiated using [`zenoh::open`](crate::open)
/// with parameters specified in the [`Config`] object.
///
/// Objects created by the session ([`Publisher`](crate::pubsub::Publisher),
/// [`Subscriber`](crate::pubsub::Subscriber), [`Querier`](crate::query::Querier), etc.),
/// have lifetimes independent of the session, but they stop functioning if all clones of the session
/// object are dropped or the session is closed with the [`close`](crate::session::Session::close) method.
///
/// ### Background entities
///
/// Sometimes it is inconvenient to keep a reference to an object (for example,
/// a [`Queryable`](crate::query::Queryable)) solely to keep it alive. There is a way to
/// avoid keeping this reference and keep the object alive until the session is closed.
/// To do this, call the [`background`](crate::query::QueryableBuilder::background) method on the
/// corresponding builder. This causes the builder to return `()` instead of the object instance and
/// keeps the instance alive while the session is alive.
///
/// ### Difference between session and runtime
/// The session object holds all declared zenoh entities (publishers, subscribers, etc.) and
/// a shared reference to the runtime object which maintains the state of the zenoh node.
/// Closing the session will close all associated entities and drop the reference to the runtime.
///
/// Typically each session has its own runtime, but in some cases
/// the session may share the runtime with other sessions. This is the case for the plugins
/// where each plugin has its own session but all plugins share the same `zenohd` runtime
/// for efficiency.
/// In this case, all these sessions will have the same network identity
/// [`Session::zid`](crate::session::Session::zid).
///
/// # Examples
/// ```
/// # #[tokio::main]
/// # async fn main() {
/// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
/// session.put("key/expression", "value").await.unwrap();
/// # }
/// ```
#[derive(Debug)]
#[repr(transparent)]
pub struct Session(Arc<SessionInner>);

impl Session {
    #[cfg(not(feature = "internal"))]
    pub(crate) fn downgrade(&self) -> WeakSession {
        WeakSession {
            inner: ManuallyDrop::new(Session(self.0.clone())),
        }
    }

    #[zenoh_macros::internal]
    pub fn downgrade(&self) -> WeakSession {
        WeakSession {
            inner: ManuallyDrop::new(Session(self.0.clone())),
        }
    }

    #[cfg(feature = "test")]
    #[allow(dead_code)]
    pub(crate) fn inner_weak(&self) -> std::sync::Weak<SessionInner> {
        Arc::downgrade(&self.0)
    }
}

impl Clone for Session {
    fn clone(&self) -> Self {
        self.0.strong_counter.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.0.strong_counter.fetch_sub(1, Ordering::Relaxed) == 1 && !self.is_closed() {
            if tokio::runtime::Handle::try_current().is_ok_and(|runtime| {
                runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread
            }) {
                let session = self.downgrade();
                zenoh_runtime::ZRuntime::Net.spawn(async move {
                    session.close_inner(SessionCloseArgs::default()).await;
                });
            } else if let Err(error) = self.close().wait() {
                tracing::error!(error)
            }
        }
    }
}

/// A weak reference to the session.
// `WeakSession` provides a weak-like semantic to the arc-like session, without using [`Weak`].
// Notably, it allows establishing reference cycles inside the session for the primitive
// implementation.
// When all `Session` instances are dropped, [`Session::close`] is called and cleans
// the reference cycles, allowing the underlying `Arc` to be properly reclaimed.
//
// (Although it was planned to be used initially, `Weak` was in fact causing errors in the session
// closing, because the primitive implementation seemed to be used in the closing operation.)
#[derive(Debug)]
pub struct WeakSession {
    inner: ManuallyDrop<Session>,
}

impl Clone for WeakSession {
    fn clone(&self) -> Self {
        self.inner.downgrade()
    }
}

impl Drop for WeakSession {
    fn drop(&mut self) {
        // SAFETY: Rust does not call drop on ManuallyDrop and all Session-allocated resources
        // except Arc<SessionInner>, will be released once last "strong" Session is dropped.
        unsafe { std::ptr::drop_in_place(&mut self.inner.0 as *mut _) };
    }
}

impl PartialEq for Session {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl PartialEq<Session> for WeakSession {
    fn eq(&self, other: &Session) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Deref for WeakSession {
    type Target = Session;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// Error indicating the operation cannot proceed because the session is closed.
///
/// It may be returned by operations like [`Session::get`] or [`Publisher::put`](crate::api::publisher::Publisher::put) when
/// [`Session::close`] has been called before.
#[derive(Debug)]
pub struct SessionClosedError;

impl fmt::Display for SessionClosedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session closed")
    }
}

impl std::error::Error for SessionClosedError {}

impl Session {
    pub(crate) fn init(
        runtime: GenericRuntime,
        aggregated_subscribers: Vec<OwnedKeyExpr>,
        aggregated_publishers: Vec<OwnedKeyExpr>,
    ) -> impl Resolve<ZResult<Session>> {
        ResolveClosure::new(move || {
            let configured_capacity = runtime
                .get_config()
                .get_typed::<Option<NonZeroUsize>>("queries_max_retained")?;
            if !zenoh_config::Config::validate_queries_max_retained(&configured_capacity) {
                bail!("queries_max_retained exceeds Semaphore::MAX_PERMITS");
            }
            let query_capacity =
                configured_capacity.map(|limit| Arc::new(Semaphore::new(limit.get())));
            let publisher_qos = runtime
                .get_config()
                .get_typed::<PublisherQoSConfList>("qos/publication")
                .unwrap();
            let state = RwLock::new(SessionState::new(
                aggregated_subscribers,
                aggregated_publishers,
                publisher_qos.into(),
                &runtime,
            ));
            let session = Session(Arc::new(SessionInner {
                strong_counter: AtomicUsize::new(1),
                runtime: runtime.clone(),
                state,
                id: runtime.next_id(),
                task_controller: TaskController::default(),
                face_id: OnceCell::new(),
                callbacks_drop_sync_group: SyncGroup::default(),
                query_capacity,
                #[cfg(test)]
                query_timeout_tasks: Mutex::new(Vec::new()),
            }));

            // Register connectivity handler
            runtime.new_handler(Arc::new(connectivity::ConnectivityHandler::new(
                session.downgrade(),
            )));

            let (_face_id, primitives) = runtime.new_primitives(Arc::new(session.downgrade()));

            zwrite!(session.0.state).primitives = Some(primitives);
            session.0.face_id.set(_face_id).unwrap(); // this is the only attempt to set value

            admin::init(session.downgrade());

            Ok(session)
        })
    }

    /// Returns the identifier of the current session. `zid()` is a convenient shortcut.
    /// See [`Session::info()`](`Session::info()`) and [`SessionInfo::zid()`](`SessionInfo::zid()`) for more details.
    pub fn zid(&self) -> ZenohId {
        self.0.runtime.zid()
    }

    /// Returns the [`EntityGlobalId`] of this Session.
    #[zenoh_macros::unstable]
    pub fn id(&self) -> EntityGlobalId {
        zenoh_protocol::core::EntityGlobalIdProto {
            zid: self.zid().into(),
            eid: self.0.id,
        }
        .into()
    }

    #[zenoh_macros::internal]
    pub fn hlc(&self) -> Option<&HLC> {
        self.0.runtime.hlc()
    }

    /// Close the zenoh [`Session`](Session).
    ///
    /// Every subscriber and queryable declared will stop receiving data, and further attempts to
    /// publish or query with the session or publishers will result in an error. Undeclaring an
    /// entity after session closing is a no-op. Session state can be checked with
    /// [`Session::is_closed`].
    ///
    /// Concurrent callers join the same cleanup. A callback that calls close
    /// from its own destructor during session cleanup acknowledges the close
    /// already in progress, allowing the destructor to return.
    ///
    /// Sessions are automatically closed when all their instances are dropped, same as `Arc`.
    /// You may still want to use this function to handle errors or close the session
    /// explicitly.
    /// # Examples
    /// ```no_run
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let subscriber = session
    ///     .declare_subscriber("key/expression")
    ///     .await
    ///     .unwrap();
    /// let subscriber_task = tokio::spawn(async move {
    ///     while let Ok(sample) = subscriber.recv_async().await {
    ///         println!("Received: {} {:?}", sample.key_expr(), sample.payload());
    ///     }
    /// });
    /// session.close().await.unwrap();
    /// // subscriber task will end as `subscriber.recv_async()` will return `Err`
    /// // subscriber undeclaration has not been sent over the wire
    /// subscriber_task.await.unwrap();
    /// # }
    /// ```
    pub fn close(&self) -> CloseBuilder<Self> {
        CloseBuilder::new(self)
    }

    /// Check if the session has been closed.
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// assert!(!session.is_closed());
    /// session.close().await.unwrap();
    /// assert!(session.is_closed());
    /// # }
    /// ```
    pub fn is_closed(&self) -> bool {
        zread!(self.0.state).primitives.is_none()
    }

    /// Undeclare a zenoh entity declared by the session.
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let keyexpr = session.declare_keyexpr("key/expression").await.unwrap();
    /// let subscriber = session
    ///     .declare_subscriber(&keyexpr)
    ///     .await
    ///     .unwrap();
    /// session.undeclare(subscriber).await.unwrap();
    /// session.undeclare(keyexpr).await.unwrap();
    /// # }
    /// ```
    pub fn undeclare<'a, T>(&'a self, decl: T) -> impl Resolve<ZResult<()>> + 'a
    where
        T: Undeclarable<&'a Session> + 'a,
    {
        UndeclarableSealed::undeclare_inner(decl, self)
    }

    /// Get the current configuration of the zenoh [`Session`](Session).
    ///
    /// The returned configuration [`Notifier`](crate::config::Notifier) can be used to read the current
    /// zenoh configuration through the `get` function or
    /// modify the zenoh configuration through the `insert`
    /// or `insert_json5` function.
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let peers = session.config().get("connect/endpoints").unwrap();
    /// # }
    /// ```
    #[zenoh_macros::unstable]
    pub fn config(&self) -> GenericConfig {
        self.0.runtime.get_config()
    }

    /// Probe higher-priority configured connect endpoints and switch the live link.
    ///
    /// Switches to a higher-priority reachable endpoint while preserving
    /// `ZenohId` and repropagating active declarations.
    #[zenoh_macros::unstable]
    pub async fn reprobe_preferred_endpoints(
        &self,
        probe_timeout: Duration,
    ) -> ZResult<crate::net::runtime::orchestrator::EndpointReprobeOutcome> {
        let runtime =
            self.0.runtime.static_runtime().ok_or_else(|| {
                zenoh_result::zerror!("Endpoint reprobing requires a native runtime")
            })?;
        runtime.reprobe_preferred_endpoints(probe_timeout).await
    }

    /// Replace configured connect endpoints at runtime and reconcile live links.
    ///
    /// Preserves `ZenohId` and active declarations across the updated connect set.
    #[zenoh_macros::unstable]
    pub async fn update_connect_endpoints(
        &self,
        endpoints: Vec<String>,
        probe_timeout: Duration,
    ) -> ZResult<Option<String>> {
        let runtime =
            self.0.runtime.static_runtime().ok_or_else(|| {
                zenoh_result::zerror!("Endpoint updates require a native runtime")
            })?;
        runtime
            .update_connect_endpoints(endpoints, probe_timeout)
            .await
    }

    /// Immediately stop forwarding publications intersecting `key_expr` to the peer `zid`.
    ///
    /// Only the `put` and `delete` samples sent *to* this peer are withheld. Its transport, its
    /// declarations, its other subscriptions, its own publications and all queries and replies
    /// are left untouched. Samples published or received after this function returns are never
    /// forwarded; samples already being routed or transmitted may still be delivered.
    ///
    /// The revocation applies to a peer *directly connected* to this session's runtime, whether
    /// the samples are published locally or routed: it has to be set on each node the peer can
    /// receive the publications from. It does not cover multicast transports, whose members
    /// cannot be addressed individually. It is not persisted in the configuration, but it does
    /// outlive the connection: it still holds if the same `zid` reconnects.
    ///
    /// Returns `false` if this exact key expression was already revoked for this peer.
    #[zenoh_macros::unstable]
    pub fn revoke_peer_key_expr<'b, TryIntoKeyExpr>(
        &self,
        zid: ZenohId,
        key_expr: TryIntoKeyExpr,
    ) -> ZResult<bool>
    where
        TryIntoKeyExpr: TryInto<KeyExpr<'b>>,
        <TryIntoKeyExpr as TryInto<KeyExpr<'b>>>::Error: Into<zenoh_result::Error>,
    {
        let key_expr = key_expr.try_into().map_err(Into::into)?;
        let runtime =
            self.0.runtime.static_runtime().ok_or_else(|| {
                zenoh_result::zerror!("Peer revocation requires a native runtime")
            })?;
        Ok(runtime.revoke_peer_key_expr(zid, &key_expr))
    }

    /// Resume forwarding publications withheld by [`Session::revoke_peer_key_expr`].
    ///
    /// `key_expr` must be the one passed to [`Session::revoke_peer_key_expr`]: clearing
    /// `topic/a` has no effect on a revocation of `topic/*`.
    ///
    /// Returns `false` if this exact key expression was not revoked for this peer.
    #[zenoh_macros::unstable]
    pub fn clear_peer_key_expr_revocation<'b, TryIntoKeyExpr>(
        &self,
        zid: ZenohId,
        key_expr: TryIntoKeyExpr,
    ) -> ZResult<bool>
    where
        TryIntoKeyExpr: TryInto<KeyExpr<'b>>,
        <TryIntoKeyExpr as TryInto<KeyExpr<'b>>>::Error: Into<zenoh_result::Error>,
    {
        let key_expr = key_expr.try_into().map_err(Into::into)?;
        let runtime =
            self.0.runtime.static_runtime().ok_or_else(|| {
                zenoh_result::zerror!("Peer revocation requires a native runtime")
            })?;
        Ok(runtime.clear_peer_key_expr_revocation(zid, &key_expr))
    }

    /// Get a new Timestamp from a Zenoh [`Session`].
    ///
    /// The returned timestamp has the current time, with the Session's runtime [`ZenohId`].
    ///
    /// # Examples
    /// ### Get a new timestamp
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let timestamp = session.new_timestamp();
    /// # }
    /// ```
    pub fn new_timestamp(&self) -> Timestamp {
        match self.0.runtime.hlc() {
            Some(hlc) => hlc.new_timestamp(),
            None => {
                // Called when the runtime is not initialized with an HLC.
                // UNIX_EPOCH returns a Timespec::zero(); unwrap should be permissible here.
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().into();
                Timestamp::new(now, self.zid().into())
            }
        }
    }
}

impl Session {
    /// Get information about the zenoh [`Session`](Session).
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let info = session.info();
    /// # }
    /// ```
    pub fn info(&self) -> SessionInfo {
        SessionInfo {
            session: self.downgrade(),
        }
    }

    /// Returns the locators this session listens on, loopback included.
    ///
    /// A listener on port `0` is reported with the port that the OS assigned. A listener
    /// configured to retry in the background is reported once it is bound.
    pub fn bound_locators(&self) -> Vec<Locator> {
        self.0.runtime.get_locators()
    }

    /// Returns the [`ShmProviderState`](ShmProviderState) associated with the current [`Session`](Session)’s [`Runtime`](Runtime).
    ///
    /// Each [`Runtime`](Runtime) may create its own provider to manage internal optimizations.
    /// This method exposes that provider so it can also be accessed at the application level.
    ///
    /// Note that the provider may not be immediately available or may be disabled via configuration.
    /// Provider initialization is concurrent and triggered by access events (both transport-internal and through this API).
    ///
    /// To use this provider, both *shared_memory* and *transport_optimization* config sections
    /// must be enabled.
    ///
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let shm_provider = session.get_shm_provider();
    /// assert!(shm_provider.into_option().is_none());
    /// std::thread::sleep(std::time::Duration::from_millis(100));
    /// let shm_provider = session.get_shm_provider();
    /// assert!(shm_provider.into_option().is_some());
    /// # }
    /// ```
    #[cfg(feature = "shared-memory")]
    #[zenoh_macros::unstable]
    pub fn get_shm_provider(&self) -> ShmProviderState {
        self.0.runtime.get_shm_provider()
    }

    /// Create a [`Subscriber`](crate::pubsub::Subscriber) for the given key expression.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The resource key expression to subscribe to
    ///
    /// # Examples
    /// ```no_run
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let subscriber = session.declare_subscriber("key/expression")
    ///     .await
    ///     .unwrap();
    /// tokio::task::spawn(async move {
    ///     while let Ok(sample) = subscriber.recv_async().await {
    ///         println!("Received: {:?}", sample);
    ///     }
    /// }).await;
    /// # }
    /// ```
    pub fn declare_subscriber<'b, TryIntoKeyExpr>(
        &self,
        key_expr: TryIntoKeyExpr,
    ) -> SubscriberBuilder<'_, 'b, DefaultHandler>
    where
        TryIntoKeyExpr: TryInto<KeyExpr<'b>>,
        <TryIntoKeyExpr as TryInto<KeyExpr<'b>>>::Error: Into<zenoh_result::Error>,
    {
        SubscriberBuilder {
            session: self,
            key_expr: TryIntoKeyExpr::try_into(key_expr).map_err(Into::into),
            origin: Locality::default(),
            handler: DefaultHandler::default(),
        }
    }

    /// Create a [`Queryable`](crate::query::Queryable) for the given key expression.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression matching the queries the
    ///   [`Queryable`](crate::query::Queryable) will reply to
    ///
    /// # Examples
    /// ```no_run
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let queryable = session.declare_queryable("key/expression")
    ///     .await
    ///     .unwrap();
    /// tokio::task::spawn(async move {
    ///     while let Ok(query) = queryable.recv_async().await {
    ///         query.reply(
    ///             "key/expression",
    ///             "value",
    ///         ).await.unwrap();
    ///     }
    /// }).await;
    /// # }
    /// ```
    pub fn declare_queryable<'b, TryIntoKeyExpr>(
        &self,
        key_expr: TryIntoKeyExpr,
    ) -> QueryableBuilder<'_, 'b, DefaultHandler>
    where
        TryIntoKeyExpr: TryInto<KeyExpr<'b>>,
        <TryIntoKeyExpr as TryInto<KeyExpr<'b>>>::Error: Into<zenoh_result::Error>,
    {
        QueryableBuilder {
            session: self,
            key_expr: key_expr.try_into().map_err(Into::into),
            complete: false,
            origin: Locality::default(),
            handler: DefaultHandler::default(),
        }
    }

    /// Create a [`Publisher`](crate::pubsub::Publisher) for the given key expression.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression matching resources to write
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let publisher = session.declare_publisher("key/expression")
    ///     .await
    ///     .unwrap();
    /// publisher.put("value").await.unwrap();
    /// # }
    /// ```
    pub fn declare_publisher<'b, TryIntoKeyExpr>(
        &self,
        key_expr: TryIntoKeyExpr,
    ) -> PublisherBuilder<'_, 'b>
    where
        TryIntoKeyExpr: TryInto<KeyExpr<'b>>,
        <TryIntoKeyExpr as TryInto<KeyExpr<'b>>>::Error: Into<zenoh_result::Error>,
    {
        PublisherBuilder {
            session: self,
            key_expr: key_expr.try_into().map_err(Into::into),
            encoding: Encoding::default(),
            congestion_control: CongestionControl::DEFAULT,
            priority: Priority::DEFAULT,
            is_express: false,
            #[cfg(feature = "unstable")]
            reliability: Reliability::DEFAULT,
            destination: Locality::default(),
        }
    }

    /// Create a [`Querier`](crate::query::Querier) for the given key expression.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - The key expression matching resources to query
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let querier = session.declare_querier("key/expression")
    ///     .await
    ///     .unwrap();
    /// let replies = querier.get().await.unwrap();
    /// # }
    /// ```
    pub fn declare_querier<'b, TryIntoKeyExpr>(
        &self,
        key_expr: TryIntoKeyExpr,
    ) -> QuerierBuilder<'_, 'b>
    where
        TryIntoKeyExpr: TryInto<KeyExpr<'b>>,
        <TryIntoKeyExpr as TryInto<KeyExpr<'b>>>::Error: Into<zenoh_result::Error>,
    {
        let qos: QoS = request::ext::QoSType::REQUEST.into();
        QuerierBuilder {
            session: self,
            key_expr: key_expr.try_into().map_err(Into::into),
            qos: qos.into(),
            destination: Locality::default(),
            target: QueryTarget::default(),
            consolidation: QueryConsolidation::default(),
            timeout: self.queries_default_timeout(),
            accept_replies: ReplyKeyExpr::default(),
        }
    }

    /// Obtain a [`Liveliness`] struct tied to this Zenoh [`Session`].
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let liveliness = session
    ///     .liveliness()
    ///     .declare_token("key/expression")
    ///     .await
    ///     .unwrap();
    /// # }
    /// ```
    pub fn liveliness(&self) -> Liveliness<'_> {
        Liveliness { session: self }
    }
}

impl Session {
    /// Informs Zenoh that you intend to use `key_expr` multiple times and that it should optimize its transmission.
    ///
    /// The returned `KeyExpr`'s internal structure may differ from what you would have obtained through a simple
    /// `key_expr.try_into()`, to save time on detecting the optimizations that have been associated with it.
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let key_expr = session.declare_keyexpr("key/expression").await.unwrap();
    /// # }
    /// ```
    pub fn declare_keyexpr<'a, 'b: 'a, TryIntoKeyExpr>(
        &'a self,
        key_expr: TryIntoKeyExpr,
    ) -> impl Resolve<ZResult<KeyExpr<'b>>> + 'a
    where
        TryIntoKeyExpr: TryInto<KeyExpr<'b>>,
        <TryIntoKeyExpr as TryInto<KeyExpr<'b>>>::Error: Into<zenoh_result::Error>,
    {
        let key_expr: ZResult<KeyExpr> = key_expr.try_into().map_err(Into::into);
        ResolveClosure::new(move || key_expr?.declare(self, true))
    }

    pub(crate) fn declare_nonwild_prefix<'a>(&self, key_expr: KeyExpr<'a>) -> ZResult<KeyExpr<'a>> {
        key_expr.declare_nonwild_prefix(self, false)
    }

    /// Publish [`SampleKind::Put`] sample directly from the session. This is a shortcut for declaring
    /// a [`Publisher`](crate::pubsub::Publisher) and calling [`put`](crate::api::publisher::Publisher::put)
    /// on it.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - Key expression matching the resources to put
    /// * `payload` - The payload to put
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    /// use zenoh::bytes::Encoding;
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// session
    ///     .put("key/expression", "payload")
    ///     .encoding(Encoding::TEXT_PLAIN)
    ///     .await
    ///     .unwrap();
    /// # }
    /// ```
    #[inline]
    pub fn put<'a, 'b: 'a, TryIntoKeyExpr, IntoZBytes>(
        &'a self,
        key_expr: TryIntoKeyExpr,
        payload: IntoZBytes,
    ) -> SessionPutBuilder<'a, 'b>
    where
        TryIntoKeyExpr: TryInto<KeyExpr<'b>>,
        <TryIntoKeyExpr as TryInto<KeyExpr<'b>>>::Error: Into<zenoh_result::Error>,
        IntoZBytes: Into<ZBytes>,
    {
        SessionPutBuilder {
            publisher: self.declare_publisher(key_expr),
            kind: PublicationBuilderPut {
                payload: payload.into(),
                encoding: Encoding::default(),
            },
            timestamp: None,
            attachment: None,
            #[cfg(feature = "unstable")]
            source_info: None,
            #[cfg(feature = "unstable")]
            timestamp_instrumentation: None,
        }
    }

    /// Publish a [`SampleKind::Delete`] sample directly from the session. This is a shortcut for declaring
    /// a [`Publisher`](crate::pubsub::Publisher) and calling [`delete`](crate::api::publisher::Publisher::delete) on it.
    ///
    /// # Arguments
    ///
    /// * `key_expr` - Key expression matching the resources to delete
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// session.delete("key/expression").await.unwrap();
    /// # }
    /// ```
    #[inline]
    pub fn delete<'a, 'b: 'a, TryIntoKeyExpr>(
        &'a self,
        key_expr: TryIntoKeyExpr,
    ) -> SessionDeleteBuilder<'a, 'b>
    where
        TryIntoKeyExpr: TryInto<KeyExpr<'b>>,
        <TryIntoKeyExpr as TryInto<KeyExpr<'b>>>::Error: Into<zenoh_result::Error>,
    {
        SessionDeleteBuilder {
            publisher: self.declare_publisher(key_expr),
            kind: PublicationBuilderDelete,
            timestamp: None,
            attachment: None,
            #[cfg(feature = "unstable")]
            source_info: None,
            #[cfg(feature = "unstable")]
            timestamp_instrumentation: None,
        }
    }
    /// Query data from the matching queryables in the system. This is a shortcut for declaring
    /// a [`Querier`](crate::query::Querier) and calling [`get`](crate::api::querier::Querier::get) on it.
    ///
    /// Unless explicitly requested via [`accept_replies`](crate::session::SessionGetBuilder::accept_replies),
    /// replies are guaranteed to have
    /// key expressions that match the requested `selector`.
    ///
    /// # Arguments
    ///
    /// * `selector` - The selection of resources to query
    ///
    /// # Examples
    /// ```
    /// # #[tokio::main]
    /// # async fn main() {
    ///
    /// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
    /// let replies = session.get("key/expression").await.unwrap();
    /// while let Ok(reply) = replies.recv_async().await {
    ///     println!(">> Received {:?}", reply.result());
    /// }
    /// # }
    /// ```
    pub fn get<'a, 'b: 'a, TryIntoSelector>(
        &'a self,
        selector: TryIntoSelector,
    ) -> SessionGetBuilder<'a, 'b, DefaultHandler>
    where
        TryIntoSelector: TryInto<Selector<'b>>,
        <TryIntoSelector as TryInto<Selector<'b>>>::Error: Into<zenoh_result::Error>,
    {
        let selector = selector.try_into().map_err(Into::into);
        let qos: QoS = request::ext::QoSType::REQUEST.into();
        SessionGetBuilder {
            session: self,
            selector,
            target: QueryTarget::DEFAULT,
            consolidation: QueryConsolidation::DEFAULT,
            qos: qos.into(),
            destination: Locality::default(),
            timeout: self.queries_default_timeout(),
            value: None,
            attachment: None,
            handler: DefaultHandler::default(),
            #[cfg(feature = "unstable")]
            source_info: None,
            #[cfg(feature = "unstable")]
            cancellation_token: None,
            #[cfg(feature = "unstable")]
            timestamp_instrumentation: None,
        }
    }
}

impl Session {
    pub(super) async fn open_owned(
        config: Config,
        cancellation: tokio_util::sync::CancellationToken,
        #[cfg(feature = "transport_tls")] programmatic_tls: Option<ProgrammaticTlsConfig>,
        link_authorizer: Option<Arc<dyn LinkFrameAuthorizer>>,
        #[cfg(test)] observe: Option<
            tokio::sync::oneshot::Sender<crate::net::runtime::WeakRuntime>,
        >,
        #[cfg(feature = "shared-memory")] shm_clients: Option<Arc<ShmClientStorage>>,
        #[cfg(feature = "unstable")] timestamp_callback: Option<GetTimestampCallback>,
    ) -> ZResult<Session> {
        if cancellation.is_cancelled() {
            return Err(crate::session::SessionOpenCancelled.into());
        }
        if !zenoh_config::Config::validate_queries_max_retained(config.0.queries_max_retained()) {
            bail!("queries_max_retained exceeds Semaphore::MAX_PERMITS");
        }
        tracing::debug!("Config: {:?}", &config);
        let aggregated_subscribers = config.0.aggregation().subscribers().clone();
        let aggregated_publishers = config.0.aggregation().publishers().clone();
        #[allow(unused_mut)] // Required for shared-memory
        let mut runtime = RuntimeBuilder::new(config).link_authorizer(link_authorizer);
        #[cfg(feature = "transport_tls")]
        {
            runtime = runtime.programmatic_tls(programmatic_tls);
        }
        #[cfg(feature = "shared-memory")]
        {
            runtime = runtime.shm_clients(shm_clients);
        }
        #[cfg(feature = "unstable")]
        {
            runtime = runtime.timestamp_callback(timestamp_callback);
        }
        let mut runtime = runtime.build().await?;
        #[cfg(test)]
        if let Some(observe) = observe {
            let _ = observe.send(crate::net::runtime::Runtime::downgrade(&runtime));
        }

        let session = match Self::init(
            runtime.clone().into(),
            aggregated_subscribers,
            aggregated_publishers,
        )
        .await
        {
            Ok(session) => session,
            Err(error) => {
                runtime.get_closee().close_inner(()).await;
                return Err(error);
            }
        };
        match runtime.start_session(&cancellation).await {
            Ok(()) if !cancellation.is_cancelled() => Ok(session),
            result => {
                session.close_opening().await;
                result?;
                Err(crate::session::SessionOpenCancelled.into())
            }
        }
    }

    pub(super) async fn close_opening(&self) {
        self.get_closee()
            .close_inner(SessionCloseArgs::default())
            .await;
    }

    pub(crate) fn runtime(&self) -> &GenericRuntime {
        &self.0.runtime
    }

    pub(crate) fn queries_default_timeout(&self) -> Duration {
        Duration::from_millis(self.0.runtime.get_config().queries_default_timeout_ms())
    }

    pub(crate) fn declare_prefix<'a>(
        &'a self,
        prefix: &'a str,
        force: bool,
    ) -> impl Resolve<ZResult<Option<ExprId>>> + 'a {
        ResolveClosure::new(move || {
            trace!("declare_prefix({:?})", prefix);
            let mut state = zwrite!(self.0.state);
            let primitives = state.primitives()?;
            match state
                .local_resources
                .iter_mut()
                .find(|(_expr_id, res)| res.resource.name() == prefix)
            {
                Some((expr_id, res)) if force || res.declared => {
                    res.count += 1;
                    Ok(Some(*expr_id))
                }
                Some(_) => Ok(None),
                None => {
                    let expr_id = state.expr_id_counter.fetch_add(1, Ordering::SeqCst);
                    let mut res = Resource::new(Box::from(prefix));
                    if let Resource::Node(res_node) = &mut res {
                        for kind in [
                            SubscriberKind::Subscriber,
                            SubscriberKind::LivelinessSubscriber,
                        ] {
                            for sub in state.subscribers(kind).values() {
                                if res_node.key_expr.intersects(&sub.key_expr) {
                                    res_node.subscribers_mut(kind).push(sub.clone());
                                }
                            }
                        }
                    }
                    state.local_resources.insert(
                        expr_id,
                        LocalResource {
                            resource: res,
                            declared: false,
                            count: 1,
                        },
                    );
                    drop(state);
                    primitives.send_declare(&mut Declare {
                        interest_id: None,
                        ext_qos: declare::ext::QoSType::DECLARE,
                        ext_tstamp: None,
                        ext_nodeid: declare::ext::NodeIdType::DEFAULT,
                        body: DeclareBody::DeclareKeyExpr(DeclareKeyExpr {
                            id: expr_id,
                            wire_expr: WireExpr {
                                scope: 0,
                                suffix: prefix.to_owned().into(),
                                mapping: Mapping::Sender,
                            },
                        }),
                    });
                    let mut state = zwrite!(self.0.state);
                    if let Some(res) = state.local_resources.get_mut(&expr_id) {
                        res.declared = true;
                    }
                    Ok(Some(expr_id))
                }
            }
        })
    }

    pub(crate) fn undeclare_prefix(&self, expr_id: ExprId) -> ZResult<()> {
        trace!("undedeclare_prefix({expr_id})");
        let mut state = zwrite!(self.0.state);
        let primitives = state.primitives()?;
        if let Some(entry) = state.local_resources.get_mut(&expr_id) {
            entry.count -= 1;
            if entry.count == 0 {
                state.local_resources.remove(&expr_id);
                drop(state);
                primitives.send_declare(&mut Declare {
                    interest_id: None,
                    ext_qos: declare::ext::QoSType::DECLARE,
                    ext_tstamp: None,
                    ext_nodeid: declare::ext::NodeIdType::DEFAULT,
                    body: DeclareBody::UndeclareKeyExpr(UndeclareKeyExpr { id: expr_id }),
                });
            }
            Ok(())
        } else {
            bail!("Unknown prefix id: {expr_id} for session: {}", self.zid())
        }
    }

    pub(crate) fn declare_publisher_inner(
        &self,
        key_expr: KeyExpr,
        destination: Locality,
    ) -> ZResult<EntityId> {
        let mut state = zwrite!(self.0.state);
        if state.primitives.is_none() {
            return Err(SessionClosedError.into());
        }
        tracing::trace!("declare_publisher({:?})", key_expr);
        let id = self.0.runtime.next_id();

        let mut pub_state = PublisherState {
            id,
            remote_id: id,
            key_expr: key_expr.clone().into_owned(),
            destination,
        };

        let declared_pub = (destination != Locality::SessionLocal)
            .then(|| {
                match state
                    .aggregated_publishers
                    .iter()
                    .find(|s| s.includes(&key_expr))
                {
                    Some(join_pub) => {
                        if let Some(joined_pub) = state.publishers.values().find(|p| {
                            p.destination != Locality::SessionLocal
                                && join_pub.includes(&p.key_expr)
                        }) {
                            pub_state.remote_id = joined_pub.remote_id;
                            None
                        } else {
                            Some(join_pub.clone().into())
                        }
                    }
                    None => {
                        if let Some(twin_pub) = state.publishers.values().find(|p| {
                            p.destination != Locality::SessionLocal && p.key_expr == key_expr
                        }) {
                            pub_state.remote_id = twin_pub.remote_id;
                            None
                        } else {
                            Some(key_expr.clone())
                        }
                    }
                }
            })
            .flatten();

        state.publishers.insert(id, pub_state);

        if let Some(res) = declared_pub {
            let primitives = state.primitives()?;
            drop(state);
            primitives.send_interest(&mut Interest {
                id,
                mode: InterestMode::CurrentFuture,
                options: InterestOptions::KEYEXPRS + InterestOptions::SUBSCRIBERS,
                wire_expr: Some(res.to_wire(self).to_owned()),
                ext_qos: network::ext::QoSType::DEFAULT,
                ext_tstamp: None,
                ext_nodeid: interest::ext::NodeIdType::DEFAULT,
            });
        }
        Ok(id)
    }

    pub(crate) fn undeclare_publisher_inner(&self, pid: Id) -> ZResult<()> {
        let mut state = zwrite!(self.0.state);
        let Ok(primitives) = state.primitives() else {
            return Ok(());
        };
        if let Some(pub_state) = state.publishers.remove(&pid) {
            trace!("undeclare_publisher({:?})", pub_state);
            if pub_state.destination != Locality::SessionLocal {
                // Note: there might be several publishers on the same KeyExpr.
                // Before calling forget_publishers(key_expr), check if this was the last one.
                if !state.publishers.values().any(|p| {
                    p.destination != Locality::SessionLocal && p.remote_id == pub_state.remote_id
                }) {
                    drop(state);
                    primitives.send_interest(&mut Interest {
                        id: pub_state.remote_id,
                        mode: InterestMode::Final,
                        // Note: InterestMode::Final options are undefined in the current protocol specification,
                        //       they are initialized here for internal use by local egress interceptors.
                        options: InterestOptions::SUBSCRIBERS,
                        wire_expr: None,
                        ext_qos: interest::ext::QoSType::DEFAULT,
                        ext_tstamp: None,
                        ext_nodeid: interest::ext::NodeIdType::DEFAULT,
                    });
                }
            }
            Ok(())
        } else {
            Err(zerror!("Unable to find publisher").into())
        }
    }

    pub(crate) fn declare_querier_inner(
        &self,
        key_expr: KeyExpr,
        destination: Locality,
    ) -> ZResult<EntityId> {
        tracing::trace!("declare_querier({:?})", key_expr);
        let mut state = zwrite!(self.0.state);
        let primitives = state.primitives()?;
        let id = self.0.runtime.next_id();
        let declared_querier = state.register_querier(id, &key_expr, destination);
        if let Some(res) = declared_querier {
            drop(state);
            primitives.send_interest(&mut Interest {
                id,
                mode: InterestMode::CurrentFuture,
                options: InterestOptions::KEYEXPRS + InterestOptions::QUERYABLES,
                wire_expr: Some(res.to_wire(self).to_owned()),
                ext_qos: interest::ext::QoSType::DEFAULT,
                ext_tstamp: None,
                ext_nodeid: interest::ext::NodeIdType::DEFAULT,
            });
        }
        Ok(id)
    }

    pub(crate) fn undeclare_querier_inner(&self, querier_id: Id) -> ZResult<()> {
        let mut state = zwrite!(self.0.state);
        let Ok(primitives) = state.primitives() else {
            return Ok(());
        };
        if let Some(querier_state) = state.queriers.remove(&querier_id) {
            trace!("undeclare_querier({:?})", querier_state);
            // Remove all pending queries from this querier. The removed queries own
            // the user callbacks (including completion/drop callbacks); they must be
            // dropped *after* the state lock is released below, otherwise a completion
            // callback that re-enters the `Session` would deadlock re-acquiring the lock.
            let removed_query_ids: Vec<_> = state
                .queries
                .iter()
                .filter(|(_, q)| q.querier_id == Some(querier_id))
                .map(|(id, _)| *id)
                .collect();
            let removed_queries = removed_query_ids
                .into_iter()
                .filter_map(|id| state.queries.remove(&id))
                .collect::<Vec<_>>();
            // Note: there might be several queriers on the same KeyExpr.
            // Before calling forget_queriers(key_expr), check if this was the last one.
            let send_final = querier_state.destination != Locality::SessionLocal
                && !state.queriers.values().any(|p| {
                    p.destination != Locality::SessionLocal
                        && p.remote_id == querier_state.remote_id
                });
            drop(state);
            // Lock released: now it is safe to drop the removed queries (and their
            // callbacks, which may re-enter the `Session`).
            drop(removed_queries);
            if send_final {
                primitives.send_interest(&mut Interest {
                    id: querier_state.remote_id,
                    mode: InterestMode::Final,
                    options: InterestOptions::empty(),
                    wire_expr: None,
                    ext_qos: interest::ext::QoSType::DEFAULT,
                    ext_tstamp: None,
                    ext_nodeid: interest::ext::NodeIdType::DEFAULT,
                });
            }
            Ok(())
        } else {
            Err(zerror!("Unable to find querier").into())
        }
    }

    fn register_callback_drop_notifier<T>(
        &self,
        external_notifier: Option<SyncGroupNotifier>,
        callback: &mut Callback<T>,
    ) where
        T: CallbackParameter,
    {
        let n = self.0.callbacks_drop_sync_group.notifier();
        callback.set_on_drop(move || {
            drop(external_notifier);
            drop(n);
        });
    }

    #[allow(unused_mut)] // for callback drop on undeclare
    pub(crate) fn declare_subscriber_inner(
        &self,
        key_expr: &KeyExpr,
        origin: Locality,
        mut callback: Callback<Sample>,
        callback_drop_notifier: Option<SyncGroupNotifier>,
    ) -> ZResult<Arc<SubscriberState>> {
        tracing::trace!("declare_subscriber({:?})", key_expr);
        let mut state = zwrite!(self.0.state);
        let primitives = state.primitives()?;
        self.register_callback_drop_notifier(callback_drop_notifier, &mut callback);
        let id = self.0.runtime.next_id();
        let (sub_state, declared_sub) = state.register_subscriber(id, key_expr, origin, callback);
        if let Some(key_expr) = declared_sub {
            drop(state);
            let wire_expr = key_expr.to_wire(self).to_owned();
            primitives.send_declare(&mut Declare {
                interest_id: None,
                ext_qos: declare::ext::QoSType::DECLARE,
                ext_tstamp: None,
                ext_nodeid: declare::ext::NodeIdType::DEFAULT,
                body: DeclareBody::DeclareSubscriber(DeclareSubscriber { id, wire_expr }),
            });
            let state = zread!(self.0.state);
            state.notify_matching_listeners(&key_expr, MatchingStatusType::Subscribers)
        } else if origin == Locality::SessionLocal {
            state.notify_matching_listeners(key_expr, MatchingStatusType::Subscribers)
        }

        Ok(sub_state)
    }

    pub(crate) fn undeclare_subscriber_inner(&self, sid: Id, kind: SubscriberKind) -> ZResult<()> {
        let mut state = zwrite!(self.0.state);
        let Ok(primitives) = state.primitives() else {
            return Ok(());
        };
        if let Some(sub_state) = state.subscribers_mut(kind).remove(&sid) {
            trace!("undeclare_subscriber({:?})", sub_state);
            for res in state
                .local_resources
                .values_mut()
                .filter_map(LocalResource::as_node_mut)
            {
                res.subscribers_mut(kind)
                    .retain(|sub| sub.id != sub_state.id);
            }
            for res in state
                .remote_resources
                .values_mut()
                .filter_map(Resource::as_node_mut)
            {
                res.subscribers_mut(kind)
                    .retain(|sub| sub.id != sub_state.id);
            }

            match kind {
                SubscriberKind::Subscriber => {
                    if sub_state.origin != Locality::SessionLocal {
                        // Note: there might be several Subscribers on the same KeyExpr.
                        // Before calling forget_subscriber(key_expr), check if this was the last one.
                        if !state.subscribers(kind).values().any(|s| {
                            s.origin != Locality::SessionLocal && s.remote_id == sub_state.remote_id
                        }) {
                            drop(state);
                            primitives.send_declare(&mut Declare {
                                interest_id: None,
                                ext_qos: declare::ext::QoSType::DECLARE,
                                ext_tstamp: None,
                                ext_nodeid: declare::ext::NodeIdType::DEFAULT,
                                body: DeclareBody::UndeclareSubscriber(UndeclareSubscriber {
                                    id: sub_state.remote_id,
                                    ext_wire_expr: WireExprType {
                                        wire_expr: WireExpr::empty(),
                                    },
                                }),
                            });
                            let state = zread!(self.0.state);
                            state.notify_matching_listeners(
                                &sub_state.key_expr,
                                MatchingStatusType::Subscribers,
                            );
                            drop(state);
                        } else {
                            drop(state);
                        }
                    } else {
                        drop(state);
                        let state = zread!(self.0.state);
                        state.notify_matching_listeners(
                            &sub_state.key_expr,
                            MatchingStatusType::Subscribers,
                        );
                        drop(state);
                    }
                }
                SubscriberKind::LivelinessSubscriber => {
                    let primitives = state.primitives()?;
                    drop(state);

                    primitives.send_interest(&mut Interest {
                        id: sub_state.id,
                        mode: InterestMode::Final,
                        // Note: InterestMode::Final options are undefined in the current protocol specification,
                        //       they are initialized here for internal use by local egress interceptors.
                        options: InterestOptions::TOKENS,
                        wire_expr: None,
                        ext_qos: interest::ext::QoSType::DEFAULT,
                        ext_tstamp: None,
                        ext_nodeid: interest::ext::NodeIdType::DEFAULT,
                    });
                }
            }

            // We need to ensure that the `state` lock is no longer held at this point to allow
            // eventual undeclaration of subscriber key expression which will happen automatically
            // on `sub_state` drop, for background subscribers.
            Ok(())
        } else {
            Err(zerror!("Unable to find subscriber").into())
        }
    }

    #[allow(unused_mut)] // for callback drop on undeclare
    pub(crate) fn declare_queryable_inner(
        &self,
        key_expr: &KeyExpr,
        complete: bool,
        origin: Locality,
        mut callback: Callback<Query>,
        callback_drop_notifier: Option<SyncGroupNotifier>,
    ) -> ZResult<Arc<QueryableState>> {
        tracing::trace!("declare_queryable({:?})", key_expr);
        let mut state = zwrite!(self.0.state);
        let primitives = state.primitives()?;
        self.register_callback_drop_notifier(callback_drop_notifier, &mut callback);
        let id = self.0.runtime.next_id();
        let qable_state = Arc::new(QueryableState {
            id,
            key_expr: key_expr.clone().into_owned(),
            complete,
            origin,
            callback,
        });

        state.queryables.insert(id, qable_state.clone());
        if origin != Locality::SessionLocal {
            drop(state);
            let qabl_info = QueryableInfoType {
                complete,
                distance: 0,
            };
            let wire_expr = key_expr.to_wire(self).to_owned();
            primitives.send_declare(&mut Declare {
                interest_id: None,
                ext_qos: declare::ext::QoSType::DECLARE,
                ext_tstamp: None,
                ext_nodeid: declare::ext::NodeIdType::DEFAULT,
                body: DeclareBody::DeclareQueryable(DeclareQueryable {
                    id,
                    wire_expr,
                    ext_info: qabl_info,
                }),
            });
        } else {
            drop(state);
        }

        let state = zread!(self.0.state);
        state.notify_matching_listeners(key_expr, MatchingStatusType::Queryables(complete));

        Ok(qable_state)
    }

    pub(crate) fn close_queryable(&self, qid: Id) -> ZResult<()> {
        let mut state = zwrite!(self.0.state);
        let Ok(primitives) = state.primitives() else {
            return Ok(());
        };
        if let Some(qable_state) = state.queryables.remove(&qid) {
            trace!("undeclare_queryable({:?})", qable_state);
            if qable_state.origin != Locality::SessionLocal {
                drop(state);
                primitives.send_declare(&mut Declare {
                    interest_id: None,
                    ext_qos: declare::ext::QoSType::DECLARE,
                    ext_tstamp: None,
                    ext_nodeid: declare::ext::NodeIdType::DEFAULT,
                    body: DeclareBody::UndeclareQueryable(UndeclareQueryable {
                        id: qable_state.id,
                        ext_wire_expr: WireExprType {
                            wire_expr: WireExpr::empty(),
                        },
                    }),
                });
            } else {
                drop(state);
            }
            let state = zread!(self.0.state);
            state.notify_matching_listeners(
                &qable_state.key_expr,
                MatchingStatusType::Queryables(qable_state.complete),
            );
            drop(state);

            // We need to ensure that the `state` lock is no longer held at this point to allow
            // eventual undeclaration of queryable key expression which will happen automatically
            // on `qable_state` drop for background queryables.
            Ok(())
        } else {
            Err(zerror!("Unable to find queryable").into())
        }
    }

    pub(crate) fn declare_liveliness_inner(&self, key_expr: &KeyExpr) -> ZResult<Id> {
        tracing::trace!("declare_liveliness({:?})", key_expr);
        let id = self.0.runtime.next_id();
        let primitives = zread!(self.0.state).primitives()?;
        primitives.send_declare(&mut Declare {
            interest_id: None,
            ext_qos: declare::ext::QoSType::DECLARE,
            ext_tstamp: None,
            ext_nodeid: declare::ext::NodeIdType::DEFAULT,
            body: DeclareBody::DeclareToken(DeclareToken {
                id,
                wire_expr: key_expr.to_wire(self).to_owned(),
            }),
        });
        Ok(id)
    }

    #[allow(unused_mut)] // for callback drop on undeclare
    pub(crate) fn declare_liveliness_subscriber_inner(
        &self,
        key_expr: &KeyExpr,
        origin: Locality,
        history: bool,
        mut callback: Callback<Sample>,
        callback_drop_notifier: Option<SyncGroupNotifier>,
    ) -> ZResult<Arc<SubscriberState>> {
        trace!("declare_liveliness_subscriber({:?})", key_expr);
        let mut state = zwrite!(self.0.state);
        let primitives = state.primitives()?;
        self.register_callback_drop_notifier(callback_drop_notifier, &mut callback);
        let id = self.0.runtime.next_id();
        let sub_state = SubscriberState {
            id,
            remote_id: id,
            key_expr: key_expr.clone().into_owned(),
            origin,
            callback: callback.clone(),
            history,
        };

        let sub_state = Arc::new(sub_state);

        state
            .subscribers_mut(SubscriberKind::LivelinessSubscriber)
            .insert(sub_state.id, sub_state.clone());

        for res in state
            .local_resources
            .values_mut()
            .filter_map(LocalResource::as_node_mut)
        {
            if key_expr.intersects(&res.key_expr) {
                res.subscribers_mut(SubscriberKind::LivelinessSubscriber)
                    .push(sub_state.clone());
            }
        }

        for res in state
            .remote_resources
            .values_mut()
            .filter_map(Resource::as_node_mut)
        {
            if key_expr.intersects(&res.key_expr) {
                res.subscribers_mut(SubscriberKind::LivelinessSubscriber)
                    .push(sub_state.clone());
            }
        }

        let known_tokens = if history {
            state
                .remote_tokens
                .values()
                .filter(|token| key_expr.intersects(token))
                .cloned()
                .collect::<Vec<KeyExpr<'static>>>()
        } else {
            vec![]
        };

        drop(state);

        if !known_tokens.is_empty() {
            self.0
                .task_controller
                .spawn_with_rt(zenoh_runtime::ZRuntime::Net, async move {
                    for token in known_tokens {
                        callback.call(Sample {
                            key_expr: token,
                            payload: ZBytes::new(),
                            kind: SampleKind::Put,
                            encoding: Encoding::default(),
                            timestamp: None,
                            qos: QoS::default(),
                            #[cfg(feature = "unstable")]
                            reliability: Reliability::Reliable,
                            #[cfg(feature = "unstable")]
                            source_info: None,
                            attachment: None,
                            #[cfg(feature = "unstable")]
                            timestamp_stack: None,
                        });
                    }
                });
        }

        primitives.send_interest(&mut Interest {
            id,
            mode: if history {
                InterestMode::CurrentFuture
            } else {
                InterestMode::Future
            },
            options: InterestOptions::KEYEXPRS + InterestOptions::TOKENS,
            wire_expr: Some(key_expr.to_wire(self).to_owned()),
            ext_qos: interest::ext::QoSType::INTEREST,
            ext_tstamp: None,
            ext_nodeid: interest::ext::NodeIdType::DEFAULT,
        });

        Ok(sub_state)
    }

    pub(crate) fn undeclare_liveliness(&self, tid: Id) -> ZResult<()> {
        let Ok(primitives) = zread!(self.0.state).primitives() else {
            return Ok(());
        };
        trace!("undeclare_liveliness({:?})", tid);
        primitives.send_declare(&mut Declare {
            interest_id: None,
            ext_qos: ext::QoSType::DECLARE,
            ext_tstamp: None,
            ext_nodeid: ext::NodeIdType::DEFAULT,
            body: DeclareBody::UndeclareToken(UndeclareToken {
                id: tid,
                ext_wire_expr: WireExprType::null(),
            }),
        });
        Ok(())
    }

    #[allow(unused_mut)] // for callback drop on undeclare
    pub(crate) fn declare_matches_listener_inner(
        &self,
        key_expr: &KeyExpr,
        destination: Locality,
        match_type: MatchingStatusType,
        mut callback: Callback<MatchingStatus>,
        callback_sync_group_notifier: Option<SyncGroupNotifier>,
    ) -> ZResult<Arc<MatchingListenerState>> {
        let id = self.0.runtime.next_id();
        tracing::trace!(
            "declare_matches_listener({:?}: {:?}) => {id}",
            match_type,
            key_expr
        );
        let mut state = zwrite!(self.0.state);
        if state.primitives.is_none() {
            return Err(SessionClosedError.into());
        }
        self.register_callback_drop_notifier(callback_sync_group_notifier, &mut callback);
        let listener_state = Arc::new(MatchingListenerState {
            id,
            current: Mutex::new(false),
            destination,
            key_expr: key_expr.clone().into_owned(),
            match_type,
            callback,
        });
        // Serialize the initial snapshot before the listener is visible to updates.
        let mut current = listener_state
            .current
            .lock()
            .expect("the unpublished matching listener has not been locked");
        let (refresh, mut pending) = watch::channel(());
        state
            .matching_listeners
            .insert(id, (refresh, listener_state.clone()));
        let session = self.downgrade();
        let listener = Arc::downgrade(&listener_state);
        self.0
            .task_controller
            .spawn_with_rt(zenoh_runtime::ZRuntime::Net, async move {
                while pending.changed().await.is_ok() {
                    let Some(listener) = listener.upgrade() else {
                        break;
                    };
                    // Snapshot lookup and user callbacks run outside the Session state lock.
                    match listener.current.lock() {
                        Ok(mut current) => {
                            if pending.has_changed().is_err() {
                                break;
                            }
                            let Ok(status) = session.matching_status(
                                &listener.key_expr,
                                listener.destination,
                                listener.match_type,
                            ) else {
                                continue;
                            };
                            if *current != status.matching() {
                                *current = status.matching();
                                listener.callback.call(status);
                            }
                        }
                        Err(error) => {
                            tracing::error!(
                                "Error trying to acquire MatchingListener lock: {error}"
                            );
                            break;
                        }
                    };
                }
            });
        drop(state);
        if self
            .matching_status(key_expr, listener_state.destination, match_type)
            .map(|s| s.matching())
            .unwrap_or(true)
        {
            *current = true;
            listener_state
                .callback
                .call(MatchingStatus { matching: true });
        }
        drop(current);
        Ok(listener_state)
    }

    fn matching_status_local(
        &self,
        key_expr: &KeyExpr,
        matching_type: MatchingStatusType,
    ) -> MatchingStatus {
        let state = zread!(self.0.state);
        let matching = match matching_type {
            MatchingStatusType::Subscribers => state
                .subscribers(SubscriberKind::Subscriber)
                .values()
                .any(|s| s.key_expr.intersects(key_expr)),
            MatchingStatusType::Queryables(false) => state
                .queryables
                .values()
                .any(|q| q.key_expr.intersects(key_expr)),
            MatchingStatusType::Queryables(true) => state
                .queryables
                .values()
                .any(|q| q.complete && q.key_expr.includes(key_expr)),
        };
        MatchingStatus { matching }
    }

    fn matching_status_remote(
        &self,
        key_expr: &KeyExpr,
        destination: Locality,
        matching_type: MatchingStatusType,
    ) -> ZResult<MatchingStatus> {
        Ok(self.0.runtime.matching_status_remote(
            key_expr,
            destination,
            matching_type,
            *self.0.face_id.get().unwrap(),
        ))
    }

    pub(crate) fn matching_status(
        &self,
        key_expr: &KeyExpr,
        destination: Locality,
        matching_type: MatchingStatusType,
    ) -> ZResult<MatchingStatus> {
        match destination {
            Locality::SessionLocal => Ok(self.matching_status_local(key_expr, matching_type)),
            Locality::Remote => self.matching_status_remote(key_expr, destination, matching_type),
            Locality::Any => {
                let local_match = self.matching_status_local(key_expr, matching_type);
                if local_match.matching() {
                    Ok(local_match)
                } else {
                    self.matching_status_remote(key_expr, destination, matching_type)
                }
            }
        }
    }

    pub(crate) fn undeclare_matches_listener_inner(&self, sid: Id) -> ZResult<()> {
        let registration = {
            let mut state = zwrite!(self.0.state);
            if state.primitives.is_none() {
                return Ok(());
            }

            state.matching_listeners.remove(&sid)
        };

        if let Some((refresh, listener)) = registration {
            // Callback destruction can close the session and wait for its tasks.
            drop(refresh);
            trace!("undeclare_matches_listener_inner({:?})", listener);
            Ok(())
        } else {
            Err(zerror!("Unable to find MatchingListener").into())
        }
    }

    #[allow(unused_mut)] // for callback drop on undeclare
    pub(crate) fn declare_transport_events_listener_inner(
        &self,
        mut callback: Callback<TransportEvent>,
        history: bool,
        callback_drop_notifier: Option<SyncGroupNotifier>,
    ) -> ZResult<Arc<TransportEventsListenerState>> {
        let id = self.runtime().next_id();
        trace!("declare_transport_events_listener_inner() => {id}");
        let mut state = zwrite!(self.0.state);
        if state.primitives.is_none() {
            return Err(SessionClosedError.into());
        }
        self.register_callback_drop_notifier(callback_drop_notifier, &mut callback);
        let listener_state = Arc::new(TransportEventsListenerState { id, callback });

        state
            .transport_events_listeners
            .insert(id, listener_state.clone());
        drop(state);

        // Send history if requested
        if history {
            for transport in self.runtime().get_transports() {
                let event = TransportEvent {
                    kind: SampleKind::Put,
                    transport,
                };
                listener_state.callback.call(event);
            }
        }

        Ok(listener_state)
    }

    #[cfg(feature = "unstable")]
    pub(crate) fn undeclare_transport_events_listener_inner(&self, sid: Id) -> ZResult<()> {
        let state = {
            let mut state = zwrite!(self.0.state);
            if state.primitives.is_none() {
                return Ok(());
            }

            state.transport_events_listeners.remove(&sid)
        };

        if let Some(state) = state {
            trace!("undeclare_transport_events_listener_inner({:?})", state);
            Ok(())
        } else {
            Err(zerror!("Unable to find TransportEventsListener").into())
        }
    }

    pub(crate) fn broadcast_transport_event(
        &self,
        kind: SampleKind,
        peer: &zenoh_transport::TransportPeer,
        is_multicast: bool,
    ) {
        let transport = Transport::new(peer, is_multicast);
        let event = TransportEvent { kind, transport };

        // Call all registered callbacks
        let listeners = zread!(self.0.state)
            .transport_events_listeners
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for listener in listeners {
            listener.callback.call(event.clone());
        }
    }

    #[allow(unused_mut)] // for callback drop on undeclare
    pub(crate) fn declare_transport_links_listener_inner(
        &self,
        mut callback: Callback<LinkEvent>,
        history: bool,
        transport: Option<Transport>,
        callback_drop_notifier: Option<SyncGroupNotifier>,
    ) -> ZResult<Arc<LinkEventsListenerState>> {
        let id = self.runtime().next_id();
        trace!("declare_transport_links_listener_inner() => {id}");
        let mut state = zwrite!(self.0.state);
        if state.primitives.is_none() {
            return Err(SessionClosedError.into());
        }
        self.register_callback_drop_notifier(callback_drop_notifier, &mut callback);
        let listener_state = Arc::new(LinkEventsListenerState {
            id,
            callback,
            transport: transport.clone(),
        });

        state
            .link_events_listeners
            .insert(id, listener_state.clone());
        drop(state);

        // Send history if requested
        if history {
            for link in self.runtime().get_links(transport.as_ref()) {
                let event = LinkEvent {
                    kind: SampleKind::Put,
                    link,
                };
                listener_state.callback.call(event);
            }
        }

        Ok(listener_state)
    }

    #[cfg(feature = "unstable")]
    pub(crate) fn undeclare_transport_links_listener_inner(&self, sid: Id) -> ZResult<()> {
        let state = {
            let mut state = zwrite!(self.0.state);
            if state.primitives.is_none() {
                return Ok(());
            }

            state.link_events_listeners.remove(&sid)
        };

        if let Some(state) = state {
            trace!("undeclare_transport_links_listener_inner({:?})", state);
            Ok(())
        } else {
            Err(zerror!("Unable to find LinkEventsListener").into())
        }
    }

    pub(crate) fn broadcast_link_event(
        &self,
        kind: SampleKind,
        transport_zid: ZenohIdProto,
        link: &zenoh_link::Link,
        is_multicast: bool,
        is_qos: bool,
    ) {
        let event = LinkEvent {
            kind,
            link: Link::new(transport_zid.into(), link, is_qos),
        };

        // Call all registered callbacks, filtering by transport if specified
        let listeners = zread!(self.0.state)
            .link_events_listeners
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for listener in listeners {
            if let Some(filter_transport) = &listener.transport {
                // Filter by both zid and is_multicast
                if filter_transport.zid == event.link.zid
                    && filter_transport.is_multicast == is_multicast
                {
                    listener.callback.call(event.clone());
                }
            } else {
                listener.callback.call(event.clone());
            }
        }
    }

    #[allow(clippy::too_many_arguments)] // TODO fixme
    pub(crate) fn execute_subscriber_callbacks(
        &self,
        local: bool,
        kind: SubscriberKind,
        wire_expr: &WireExpr,
        qos: push::ext::QoSType,
        msg: &mut PushBody,
        historical: bool,
        #[cfg(feature = "unstable")] reliability: Reliability,
    ) {
        let state = zread!(self.0.state);
        if state.primitives.is_none() {
            return; // Session closing or closed
        }
        let callbacks = state.subscriber_callbacks(local, kind, wire_expr, historical);
        drop(state);
        callbacks.call(
            true,
            qos,
            msg,
            #[cfg(feature = "unstable")]
            reliability,
            // NOTE: execute_subscriber_callbacks is currently only called for Liveliness subscribers,
            // so there is no need to pass ext_ts_stack in its parameters.
            #[cfg(feature = "unstable")]
            None,
        );
    }

    #[allow(clippy::too_many_arguments)] // TODO fixme
    pub(crate) fn resolve_put(
        &self,
        key_expr: &KeyExpr,
        payload: ZBytes,
        kind: SampleKind,
        encoding: Encoding,
        congestion_control: CongestionControl,
        priority: Priority,
        is_express: bool,
        destination: Locality,
        #[cfg(feature = "unstable")] reliability: Reliability,
        timestamp: Option<uhlc::Timestamp>,
        #[cfg(feature = "unstable")] source_info: Option<SourceInfo>,
        attachment: Option<ZBytes>,
        #[cfg(feature = "unstable")] timestamp_instrumentation: Option<TimestampInstrumentation>,
    ) -> ZResult<()> {
        trace!("write({:?}, [...])", key_expr);
        let state = zread!(self.0.state);
        let primitives = state.primitives()?;
        let wire_expr = key_expr.to_wire(self);
        let mut callbacks = SubscriberCallbacks::default();
        if destination != Locality::Remote {
            callbacks =
                state.subscriber_callbacks(true, SubscriberKind::Subscriber, &wire_expr, false);
        }
        drop(state);
        let timestamp = timestamp.or_else(|| self.0.runtime.new_timestamp());
        let ext_qos = push::ext::QoSType::new(priority.into(), congestion_control, is_express);
        let mut push = Push {
            wire_expr: wire_expr.to_owned(),
            ext_qos,
            ..Push::from(match kind {
                SampleKind::Put => PushBody::Put(Put {
                    timestamp,
                    encoding: encoding.into(),
                    #[cfg(feature = "unstable")]
                    ext_sinfo: source_info.map(Into::into),
                    #[cfg(not(feature = "unstable"))]
                    ext_sinfo: None,
                    #[cfg(feature = "shared-memory")]
                    ext_shm: None,
                    ext_attachment: attachment.map(Into::into),
                    ext_unknown: vec![],
                    payload: payload.into(),
                }),
                SampleKind::Delete => PushBody::Del(Del {
                    timestamp,
                    #[cfg(feature = "unstable")]
                    ext_sinfo: source_info.map(Into::into),
                    #[cfg(not(feature = "unstable"))]
                    ext_sinfo: None,
                    ext_attachment: attachment.map(Into::into),
                    ext_unknown: vec![],
                }),
            })
        };
        #[cfg(feature = "unstable")]
        if let Some(instrumentation) = timestamp_instrumentation {
            use zenoh_protocol::network::timestamp_stack::{
                interception_point, TimestampStack, TsStackType,
            };
            let mut ext_ts_stack = Some(TsStackType {
                ts_stack: TimestampStack {
                    conf_flags: instrumentation.conf_flags(),
                    stack: vec![],
                },
            });
            {
                let rt = self.0.runtime.get_inner();
                push_ts_interception(&mut ext_ts_stack, || Some(rt), interception_point::SEND);
            }
            push.ext_ts_stack = ext_ts_stack;
        }
        let has_local_callbacks = !callbacks.is_empty();
        if destination != Locality::SessionLocal {
            primitives.send_push_consume(
                &mut push,
                #[cfg(feature = "unstable")]
                reliability,
                #[cfg(not(feature = "unstable"))]
                Reliability::DEFAULT,
                !has_local_callbacks,
            );
        }
        if has_local_callbacks {
            #[cold]
            fn call_local(
                callbacks: SubscriberCallbacks,
                push: &mut Push,
                #[cfg(feature = "unstable")] reliability: Reliability,
                #[cfg(feature = "unstable")] timestamp_stack: Option<
                    zenoh_protocol::network::timestamp_stack::TimestampStack,
                >,
            ) {
                callbacks.call(
                    true,
                    push.ext_qos,
                    &mut push.payload,
                    #[cfg(feature = "unstable")]
                    reliability,
                    #[cfg(feature = "unstable")]
                    timestamp_stack,
                );
            }

            #[cfg(feature = "unstable")]
            {
                let rt = self.0.runtime.get_inner();
                push_ts_interception(
                    &mut push.ext_ts_stack,
                    || Some(rt),
                    zenoh_protocol::network::timestamp_stack::interception_point::RECEIVE,
                );
            }
            #[cfg(feature = "unstable")]
            let timestamp_stack = push.ext_ts_stack.as_ref().map(|ts| ts.ts_stack.clone());
            call_local(
                callbacks,
                &mut push,
                #[cfg(feature = "unstable")]
                reliability,
                #[cfg(feature = "unstable")]
                timestamp_stack,
            );
        }
        // ext_unknown is not touched by routing/callbacks, so it must be empty
        // we let the compiler knows it so it can optimize its drop out
        // (`Vec<ZExtUnknown>::drop` was visible in flamegraph before this change)
        match push.payload {
            PushBody::Put(Put { ext_unknown, .. }) | PushBody::Del(Del { ext_unknown, .. })
                if ext_unknown.is_empty() => {}
            _ => unsafe { hint::unreachable_unchecked() },
        }
        Ok(())
    }

    #[cfg(feature = "internal")]
    #[allow(dead_code)]
    pub(crate) fn static_runtime(&self) -> Option<&Runtime> {
        self.0.runtime.static_runtime()
    }

    // Important: this function should be called while state lock is being held, to ensure that
    // on_cancel callback will not be fired until query is registered.
    #[cfg(not(feature = "unstable"))]
    fn register_query_cancellation(
        &self,
        querier_notifier: Option<SyncGroupNotifier>,
        callback: &mut Callback<Reply>,
    ) -> ZResult<()> {
        self.register_callback_drop_notifier(querier_notifier, callback);
        Ok(())
    }

    #[cfg(feature = "unstable")]
    fn register_query_cancellation<F>(
        &self,
        cancellation_token: Option<CancellationToken>,
        querier_notifier: Option<SyncGroupNotifier>,
        on_cancel: F,
        callback: &mut Callback<Reply>,
    ) -> ZResult<()>
    where
        F: FnOnce() -> ZResult<()> + Clone + Send + Sync + 'static,
    {
        if let Some(ct) = cancellation_token {
            if let Some(ct_notifier) = ct.notifier() {
                if let Ok(handler_id) = ct.add_on_cancel_handler(on_cancel.clone()) {
                    let session_notifier = self.0.callbacks_drop_sync_group.notifier();
                    callback.set_on_drop(move || {
                        drop(session_notifier);
                        ct.remove_on_cancel_handler(handler_id);
                        drop(ct_notifier);
                        drop(querier_notifier);
                    });
                    return Ok(());
                }
            }
            bail!("Query was cancelled")
        }

        self.register_callback_drop_notifier(querier_notifier, callback);
        Ok(())
    }

    #[allow(unused_mut)] // for callback drop on undeclare
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn query(
        &self,
        key_expr: &KeyExpr<'_>,
        parameters: &Parameters<'_>,
        target: QueryTarget,
        consolidation: QueryConsolidation,
        qos: QoS,
        destination: Locality,
        timeout: Duration,
        value: Option<(ZBytes, Encoding)>,
        attachment: Option<ZBytes>,
        #[cfg(feature = "unstable")] source: Option<SourceInfo>,
        callback: Callback<Reply>,
        #[cfg(feature = "unstable")] cancellation_token: Option<CancellationToken>,
        querier_id: Option<EntityId>,
        querier_notifier: Option<SyncGroupNotifier>,
        #[cfg(feature = "unstable")] timestamp_instrumentation: Option<TimestampInstrumentation>,
    ) -> ZResult<()> {
        tracing::trace!(
            "get({}, {:?}, {:?})",
            Selector::borrowed(key_expr, parameters),
            target,
            consolidation
        );
        let state = zwrite!(self.0.state);
        let consolidation = match consolidation.mode {
            #[cfg(feature = "unstable")]
            ConsolidationMode::Auto if parameters.time_range().is_some() => ConsolidationMode::None,
            ConsolidationMode::Auto => ConsolidationMode::Latest,
            mode => mode,
        };
        let primitives = state.primitives()?;
        let retained_capacity = self
            .0
            .query_capacity
            .as_ref()
            .map(|capacity| capacity.clone().try_acquire_owned().map(Arc::new))
            .transpose()?;
        // On pre-registration failure or unwind, release the state lock before
        // the original callback, and return capacity only after that callback.
        let mut query_owners = (state, callback, retained_capacity);
        // Keep the standard spelling available across both pinned compiler profiles.
        #[allow(deprecated)]
        let qid = query_owners
            .0
            .qid_counter
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |next_id| {
                next_id.checked_add(1)
            })
            .map_err(|_| zerror!("Query identifier space exhausted"))?;
        self.register_query_cancellation(
            #[cfg(feature = "unstable")]
            cancellation_token,
            querier_notifier,
            #[cfg(feature = "unstable")]
            {
                let s = self.downgrade();
                move || {
                    let _ = s.cancel_query(qid);
                    Ok(())
                }
            },
            &mut query_owners.1,
        )?;

        let nb_final = match destination {
            Locality::Any => 2,
            _ => 1,
        };
        let token = self.0.task_controller.get_cancellation_token();
        let timeout_cancellation = token.clone().drop_guard();
        let timeout_task = self
            .0
            .task_controller
            .spawn_with_rt(zenoh_runtime::ZRuntime::Net, {
                // Hold no capacity here: a cancelled task can wait for Net long after its query ended.
                let timeout_owners = (self.downgrade(), token);
                async move {
                    tokio::select! {
                        _ = tokio::time::sleep(timeout) => {
                            let mut state = zwrite!(timeout_owners.0.0.state);
                            if let Some(query) = state.queries.remove(&qid) {
                                std::mem::drop(state);
                                tracing::debug!("Timeout on query {}! Send error and close.", qid);
                                if query.reception_mode == ConsolidationMode::Latest {
                                    for (_, reply) in query.replies.unwrap().into_iter() {
                                        query.callback.call(reply);
                                    }
                                }
                                query.callback.call(Reply {
                                    result: Err(ReplyError::new("Timeout", Encoding::ZENOH_STRING)),
                                    #[cfg(feature = "unstable")]
                                    replier_id: None
                                });
                            }
                        }
                        _ = timeout_owners.1.cancelled() => {}
                    }
                    drop(timeout_owners);
                }
            });
        #[cfg(test)]
        self.0
            .query_timeout_tasks
            .lock()
            .unwrap()
            .push(timeout_task);
        #[cfg(not(test))]
        drop(timeout_task);

        tracing::trace!("Register query {} (nb_final = {})", qid, nb_final);
        query_owners.0.queries.insert(
            qid,
            QueryState {
                nb_final,
                key_expr: key_expr.key_expr().into(),
                parameters: parameters.clone().into_owned(),
                reception_mode: consolidation,
                replies: (consolidation != ConsolidationMode::None).then(HashMap::new),
                callback: query_owners.1,
                querier_id,
                _timeout_cancellation: timeout_cancellation,
                _retained_capacity: query_owners.2,
            },
        );
        drop(query_owners.0);

        #[cfg(not(feature = "unstable"))]
        let ext_ts_stack = None;
        #[cfg(feature = "unstable")]
        let mut ext_ts_stack = timestamp_instrumentation.and_then(|instrumentation| {
            use zenoh_protocol::network::timestamp_stack::{
                interception_point, TimestampStack, TsStackType,
            };
            let mut ext_ts_stack = Some(TsStackType {
                ts_stack: TimestampStack {
                    conf_flags: instrumentation.conf_flags(),
                    stack: vec![],
                },
            });
            {
                let rt = self.0.runtime.get_inner();
                push_ts_interception(&mut ext_ts_stack, || Some(rt), interception_point::SEND);
            }
            ext_ts_stack
        });
        if destination != Locality::SessionLocal {
            let wexpr = key_expr.to_wire(self).to_owned();
            let ext_attachment = attachment.clone().map(Into::into);
            primitives.send_request(&mut Request {
                id: qid,
                wire_expr: wexpr.clone(),
                ext_qos: qos.into(),
                ext_tstamp: None,
                ext_nodeid: request::ext::NodeIdType::DEFAULT,
                ext_target: target,
                ext_budget: None,
                ext_timeout: Some(timeout),
                payload: RequestBody::Query(zenoh_protocol::zenoh::Query {
                    consolidation,
                    parameters: parameters.to_string(),
                    #[cfg(feature = "unstable")]
                    ext_sinfo: source.clone().map(Into::into),
                    #[cfg(not(feature = "unstable"))]
                    ext_sinfo: None,
                    ext_body: value.as_ref().map(|v| query::ext::QueryBodyType {
                        #[cfg(feature = "shared-memory")]
                        ext_shm: None,
                        encoding: v.1.clone().into(),
                        payload: v.0.clone().into(),
                    }),
                    ext_attachment,
                    ext_unknown: vec![],
                }),
                ext_ts_stack: ext_ts_stack.clone(),
            });
        }
        if destination != Locality::Remote {
            #[cfg(feature = "unstable")]
            {
                let rt = self.0.runtime.get_inner();
                push_ts_interception(
                    &mut ext_ts_stack,
                    || Some(rt),
                    zenoh_protocol::network::timestamp_stack::interception_point::RECEIVE,
                );
            }
            self.handle_query(
                zread!(self.0.state),
                true,
                key_expr,
                parameters.as_str(),
                qid,
                target,
                consolidation,
                qos,
                #[cfg(feature = "unstable")]
                source,
                value.as_ref().map(|v| query::ext::QueryBodyType {
                    #[cfg(feature = "shared-memory")]
                    ext_shm: None,
                    encoding: v.1.clone().into(),
                    payload: v.0.clone().into(),
                }),
                attachment,
                #[cfg(feature = "unstable")]
                ext_ts_stack.map(|ext| ext.ts_stack),
            );
        }
        Ok(())
    }

    #[cfg(feature = "unstable")]
    pub(crate) fn cancel_query(&self, qid: Id) -> ZResult<()> {
        tracing::debug!("Cancelling query: {qid}");
        let mut state = zwrite!(self.0.state);
        match state.queries.remove(&qid) {
            Some(_) => bail!("Unable to find query {qid}"),
            None => Ok(()),
        }
    }

    #[allow(unused_mut)] // for callback drop on undeclare
    pub(crate) fn liveliness_query(
        &self,
        key_expr: &KeyExpr<'_>,
        timeout: Duration,
        mut callback: Callback<Reply>,
        #[cfg(feature = "unstable")] cancellation_token: Option<CancellationToken>,
    ) -> ZResult<()> {
        tracing::trace!("liveliness.get({}, {:?})", key_expr, timeout);
        let mut state = zwrite!(self.0.state);
        // Queries must use the same id generator as liveliness subscribers.
        // This is because both query's id and subscriber's id are used as interest id,
        // so both must not overlap.
        let id = self.0.runtime.next_id();
        let primitives = state.primitives()?;
        self.register_query_cancellation(
            #[cfg(feature = "unstable")]
            cancellation_token,
            None,
            #[cfg(feature = "unstable")]
            {
                let s = self.downgrade();
                move || {
                    let _ = s.cancel_liveliness_query(id);
                    Ok(())
                }
            },
            &mut callback,
        )?;
        let token = self.0.task_controller.get_cancellation_token();
        self.0.task_controller
            .spawn_with_rt(zenoh_runtime::ZRuntime::Net, {
                let session = self.downgrade();
                async move {
                    tokio::select! {
                        _ = tokio::time::sleep(timeout) => {
                            let mut state = zwrite!(session.0.state);
                            if let Some(query) = state.liveliness_queries.remove(&id) {
                                std::mem::drop(state);
                                tracing::debug!("Timeout on liveliness query {}! Send error and close.", id);
                                query.callback.call(Reply {
                                    result: Err(ReplyError::new("Timeout", Encoding::ZENOH_STRING)),
                                    #[cfg(feature = "unstable")]
                                    replier_id: None
                                });
                            }
                        }
                        _ = token.cancelled() => {}
                    }
                }
            });

        // NOTE(regions): we don't exec the callback with known tokens in
        // `SessionState::remote_tokens` because the gateway resends current tokens on every query.
        // While this is not trictly necessary, it is precisely how the protocol works on the wire
        // as of Zenoh 1.7.2.

        tracing::trace!("Register liveliness query {}", id);
        let wexpr = key_expr.to_wire(self).to_owned();
        state
            .liveliness_queries
            .insert(id, LivelinessQueryState { callback });
        drop(state);

        primitives.send_interest(&mut Interest {
            id,
            mode: InterestMode::Current,
            options: InterestOptions::KEYEXPRS + InterestOptions::TOKENS,
            wire_expr: Some(wexpr.clone()),
            ext_qos: interest::ext::QoSType::DEFAULT,
            ext_tstamp: None,
            ext_nodeid: interest::ext::NodeIdType::DEFAULT,
        });

        Ok(())
    }

    #[cfg(feature = "unstable")]
    pub(crate) fn cancel_liveliness_query(&self, qid: Id) -> ZResult<()> {
        tracing::debug!("Cancelling liveliness query: {qid}");
        let mut state = zwrite!(self.0.state);
        match state.liveliness_queries.remove(&qid) {
            Some(_) => bail!("Unable to find liveliness query {qid}"),
            None => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_query(
        &self,
        state: RwLockReadGuard<'_, SessionState>,
        local: bool,
        key_expr: &KeyExpr<'_>,
        parameters: &str,
        qid: RequestId,
        target: QueryTarget,
        _consolidation: ConsolidationMode,
        qos: QoS,
        #[cfg(feature = "unstable")] source_info: Option<SourceInfo>,
        body: Option<QueryBodyType>,
        attachment: Option<ZBytes>,
        #[cfg(feature = "unstable")] timestamp_stack: Option<
            zenoh_protocol::network::timestamp_stack::TimestampStack,
        >,
    ) {
        let Ok(primitives) = state.primitives() else {
            return;
        };
        let queryables = state
            .queryables
            .iter()
            .filter(|(_, queryable)| {
                (queryable.origin == Locality::Any
                    || (local == (queryable.origin == Locality::SessionLocal)))
                    && (queryable.complete || target != QueryTarget::AllComplete)
                    && queryable.key_expr.intersects(key_expr)
            })
            .map(|(id, qable)| (*id, qable.callback.clone()))
            .collect::<Vec<(u32, Callback<Query>)>>();

        drop(state);

        let zid = self.zid();

        #[cfg(feature = "unstable")]
        let query_ts_stack = timestamp_stack
            .as_ref()
            .and_then(|ts| TimestampStack::try_from(ts).ok());

        let query_inner = Arc::new(QueryInner {
            key_expr: key_expr.clone().into_owned(),
            parameters: parameters.to_owned().into(),
            qid,
            zid: zid.into(),
            qos,
            #[cfg(feature = "unstable")]
            source_info,
            primitives: if local {
                ReplyPrimitives::new_local(self.downgrade())
            } else {
                ReplyPrimitives::new_remote(Some(self.downgrade()), primitives.into_primitives())
            },
            #[cfg(feature = "unstable")]
            runtime: Some(self.0.runtime.downgrade()),
            #[cfg(feature = "unstable")]
            query_ts_stack,
        });
        if !queryables.is_empty() {
            let mut query = Query {
                inner: query_inner,
                eid: 0,
                value: body.map(|b| (b.payload.into(), b.encoding.into())),
                attachment,
            };
            for (eid, cb) in queryables {
                query.eid = eid;
                cb.call(query.clone());
            }
        }
    }

    pub(crate) fn get_publisher_qos_overwrite(&self, key_expr: &keyexpr) -> PublisherQoSConfig {
        // get overwritten builder
        let state = zread!(self.0.state);
        let mut nodes_including = state
            .publisher_qos_tree
            .nodes_including(key_expr)
            .filter(|n| n.weight().is_some())
            .peekable();
        if let Some(node) = nodes_including.next() {
            if nodes_including.peek().is_some() {
                tracing::warn!(
                    "Publisher declared on `{}` which is included by multiple key_exprs in qos config ({}). Using qos config for `{}`",
                    key_expr,
                    nodes_including.map(|n| n.keyexpr().to_string()).join(", "),
                    node.keyexpr(),
                );
            }
            return node
                .weight()
                .expect("first node weight should not be None")
                .clone();
        }
        PublisherQoSConfig::default()
    }
}

impl Primitives for WeakSession {
    fn send_interest(&self, msg: &mut zenoh_protocol::network::Interest) {
        trace!("recv Interest {} {:?}", msg.id, msg.wire_expr);
    }
    fn send_declare(&self, msg: &mut zenoh_protocol::network::Declare) {
        match &mut msg.body {
            zenoh_protocol::network::DeclareBody::DeclareKeyExpr(m) => {
                trace!("recv DeclareKeyExpr {} {:?}", m.id, m.wire_expr);
                let state = &mut zwrite!(self.0.state);
                if state.primitives.is_none() {
                    return; // Session closing or closed
                }
                match state.remote_key_to_expr(&m.wire_expr) {
                    Ok(key_expr) => {
                        let mut res_node = ResourceNode::new(key_expr.clone().into());
                        for kind in [
                            SubscriberKind::Subscriber,
                            SubscriberKind::LivelinessSubscriber,
                        ] {
                            for sub in state.subscribers(kind).values() {
                                if key_expr.intersects(&sub.key_expr) {
                                    res_node.subscribers_mut(kind).push(sub.clone());
                                }
                            }
                        }

                        state
                            .remote_resources
                            .insert(m.id, Resource::Node(res_node));
                    }
                    Err(e) => error!(
                        "Received Resource for invalid wire_expr `{}`: {}",
                        m.wire_expr, e
                    ),
                }
            }
            zenoh_protocol::network::DeclareBody::UndeclareKeyExpr(m) => {
                trace!("recv UndeclareKeyExpr {}", m.id);
            }
            zenoh_protocol::network::DeclareBody::DeclareSubscriber(m) => {
                trace!("recv DeclareSubscriber {} {:?}", m.id, m.wire_expr);
                {
                    let mut state = zwrite!(self.0.state);
                    if state.primitives.is_none() {
                        return; // Session closing or closed
                    }
                    match state
                        .wireexpr_to_keyexpr(&m.wire_expr, false)
                        .map(|e| e.into_owned())
                    {
                        Ok(expr) => {
                            state.remote_subscribers.insert(m.id, expr.clone());
                            state.notify_matching_listeners(&expr, MatchingStatusType::Subscribers);
                        }
                        Err(err) => {
                            tracing::error!(
                                "Received DeclareSubscriber for unknown wire_expr: {}",
                                err
                            )
                        }
                    }
                }
            }
            zenoh_protocol::network::DeclareBody::UndeclareSubscriber(m) => {
                trace!("recv UndeclareSubscriber {:?}", m.id);
                let mut state = zwrite!(self.0.state);
                if state.primitives.is_none() {
                    return; // Session closing or closed
                }
                if let Some(expr) = state.remote_subscribers.remove(&m.id) {
                    state.notify_matching_listeners(&expr, MatchingStatusType::Subscribers);
                } else {
                    tracing::error!("Received Undeclare Subscriber for unknown id: {}", m.id);
                }
            }
            zenoh_protocol::network::DeclareBody::DeclareQueryable(m) => {
                trace!("recv DeclareQueryable {} {:?}", m.id, m.wire_expr);
                {
                    let mut state = zwrite!(self.0.state);
                    if state.primitives.is_none() {
                        return; // Session closing or closed
                    }
                    match state
                        .wireexpr_to_keyexpr(&m.wire_expr, false)
                        .map(|e| e.into_owned())
                    {
                        Ok(expr) => {
                            let prev = state
                                .remote_queryables
                                .insert(m.id, (expr.clone(), m.ext_info.complete));
                            if let Some((prev_expr, prev_complete)) = prev {
                                state.notify_matching_listeners(
                                    &prev_expr,
                                    MatchingStatusType::Queryables(prev_complete),
                                );
                            }
                            state.notify_matching_listeners(
                                &expr,
                                MatchingStatusType::Queryables(m.ext_info.complete),
                            );
                        }
                        Err(err) => {
                            tracing::error!(
                                "Received DeclareQueryable for unknown wire_expr: {}",
                                err
                            )
                        }
                    }
                }
            }
            zenoh_protocol::network::DeclareBody::UndeclareQueryable(m) => {
                trace!("recv UndeclareQueryable {:?}", m.id);
                let mut state = zwrite!(self.0.state);
                if state.primitives.is_none() {
                    return; // Session closing or closed
                }
                if let Some((expr, complete)) = state.remote_queryables.remove(&m.id) {
                    state
                        .notify_matching_listeners(&expr, MatchingStatusType::Queryables(complete));
                } else {
                    tracing::error!("Received Undeclare Queryable for unknown id: {}", m.id);
                }
            }
            zenoh_protocol::network::DeclareBody::DeclareToken(m) => {
                trace!("recv DeclareToken {:?}", m.id);

                let mut state = zwrite!(self.0.state);
                if state.primitives.is_none() {
                    return; // Session closing or closed
                }
                match state
                    .wireexpr_to_keyexpr(&m.wire_expr, false)
                    .map(|e| e.into_owned())
                {
                    Ok(key_expr) => {
                        if let Some(interest_id) = msg.interest_id {
                            if let Some(query) = state.liveliness_queries.get(&interest_id) {
                                let reply = Reply {
                                    result: Ok(Sample {
                                        key_expr,
                                        payload: ZBytes::new(),
                                        kind: SampleKind::Put,
                                        encoding: Encoding::default(),
                                        timestamp: None,
                                        qos: QoS::default(),
                                        #[cfg(feature = "unstable")]
                                        reliability: Reliability::Reliable,
                                        #[cfg(feature = "unstable")]
                                        source_info: None,
                                        attachment: None,
                                        #[cfg(feature = "unstable")]
                                        timestamp_stack: None,
                                    }),
                                    #[cfg(feature = "unstable")]
                                    replier_id: None,
                                };

                                query.callback.call(reply);
                                return;
                            }
                        }
                        if let Entry::Vacant(e) = state.remote_tokens.entry(m.id) {
                            e.insert(key_expr.clone());
                            drop(state);

                            self.execute_subscriber_callbacks(
                                false,
                                SubscriberKind::LivelinessSubscriber,
                                &m.wire_expr,
                                Default::default(),
                                &mut Put::default().into(),
                                // interest_id is set if the Token is an Interest::Current.
                                // This is used to decide if subs with history=false should be called or not
                                msg.interest_id.is_some(),
                                #[cfg(feature = "unstable")]
                                Reliability::Reliable,
                            );
                        }
                    }
                    Err(err) => {
                        tracing::error!("Received DeclareToken for unknown wire_expr: {}", err)
                    }
                }
            }
            zenoh_protocol::network::DeclareBody::UndeclareToken(m) => {
                trace!("recv UndeclareToken {:?}", m.id);
                {
                    let mut state = zwrite!(self.0.state);
                    if state.primitives.is_none() {
                        return; // Session closing or closed
                    }
                    // interest_id is set if the Token is an Interest::Current.
                    // This is used to decide if liveliness subs with history=false should be called or not
                    // NOTE: an UndeclareToken is most likely not an Interest::Current
                    let interest_current = msg.interest_id.is_some();
                    if let Some(key_expr) = state.remote_tokens.remove(&m.id) {
                        drop(state);
                        self.execute_subscriber_callbacks(
                            false,
                            SubscriberKind::LivelinessSubscriber,
                            &key_expr.to_wire(self),
                            Default::default(),
                            &mut Del::default().into(),
                            interest_current,
                            #[cfg(feature = "unstable")]
                            Reliability::Reliable,
                        );
                    } else if m.ext_wire_expr.wire_expr != WireExpr::empty() {
                        match state
                            .wireexpr_to_keyexpr(&m.ext_wire_expr.wire_expr, false)
                            .map(|e| e.into_owned())
                        {
                            Ok(key_expr) => {
                                drop(state);
                                self.execute_subscriber_callbacks(
                                    false,
                                    SubscriberKind::LivelinessSubscriber,
                                    &key_expr.to_wire(self),
                                    Default::default(),
                                    &mut Del::default().into(),
                                    interest_current,
                                    #[cfg(feature = "unstable")]
                                    Reliability::Reliable,
                                );
                            }
                            Err(err) => {
                                tracing::error!(
                                    "Received UndeclareToken for unknown wire_expr: {}",
                                    err
                                )
                            }
                        }
                    }
                }
            }
            DeclareBody::DeclareFinal(DeclareFinal) => {
                trace!("recv DeclareFinal {:?}", msg.interest_id);

                let Some(interest_id) = msg.interest_id else {
                    tracing::error!("Received DeclareFinal without interest id");
                    return;
                };

                let mut state = zwrite!(self.0.state);
                let _ = state.liveliness_queries.remove(&interest_id);
            }
        }
    }

    #[inline(always)]
    fn send_push_consume(&self, msg: &mut Push, _reliability: Reliability, consume: bool) {
        trace!("recv Push {:?}", msg);
        let state = zread!(self.0.state);
        let callbacks =
            state.subscriber_callbacks(false, SubscriberKind::Subscriber, &msg.wire_expr, false);
        drop(state);
        #[cfg(feature = "unstable")]
        {
            let rt = self.0.runtime.get_inner();
            push_ts_interception(
                &mut msg.ext_ts_stack,
                || Some(rt),
                zenoh_protocol::network::timestamp_stack::interception_point::RECEIVE,
            );
        }
        callbacks.call(
            consume,
            msg.ext_qos,
            &mut msg.payload,
            #[cfg(feature = "unstable")]
            _reliability,
            #[cfg(feature = "unstable")]
            msg.ext_ts_stack.as_ref().map(|ts| ts.ts_stack.clone()),
        );
    }

    fn send_request(&self, msg: &mut Request) {
        trace!("recv Request {:?}", msg);
        #[cfg(feature = "unstable")]
        {
            let rt = self.0.runtime.get_inner();
            push_ts_interception(
                &mut msg.ext_ts_stack,
                || Some(rt),
                zenoh_protocol::network::timestamp_stack::interception_point::RECEIVE,
            );
        }
        match &mut msg.payload {
            RequestBody::Query(m) => {
                let state = zread!(self.0.state);
                match state
                    .wireexpr_to_keyexpr(&msg.wire_expr, false)
                    .map(|k| k.into_owned())
                {
                    Ok(key_expr) => {
                        self.handle_query(
                            state,
                            false,
                            &key_expr,
                            &m.parameters,
                            msg.id,
                            msg.ext_target,
                            m.consolidation,
                            msg.ext_qos.into(),
                            #[cfg(feature = "unstable")]
                            m.ext_sinfo.map(Into::into),
                            mem::take(&mut m.ext_body),
                            mem::take(&mut m.ext_attachment).map(Into::into),
                            #[cfg(feature = "unstable")]
                            mem::take(&mut msg.ext_ts_stack).map(|ts| ts.ts_stack),
                        );
                    }
                    Err(err) => {
                        error!("Received Query for unknown key_expr: {}", err);
                    }
                }
            }
        }
    }

    fn send_response(&self, msg: &mut Response) {
        trace!("recv Response {:?}", msg);
        #[cfg(feature = "unstable")]
        {
            let rt = self.0.runtime.get_inner();
            push_ts_interception(
                &mut msg.ext_ts_stack,
                || Some(rt),
                zenoh_protocol::network::timestamp_stack::interception_point::RECEIVE,
            );
        }
        match &mut msg.payload {
            ResponseBody::Err(e) => {
                let mut state = zwrite!(self.0.state);
                if state.primitives.is_none() {
                    return; // Session closing or closed
                }
                match state.queries.get_mut(&msg.rid) {
                    Some(query) => {
                        let callback = (query.callback.clone(), query._retained_capacity.clone());
                        std::mem::drop(state);
                        let new_reply = Reply {
                            result: Err(ReplyError {
                                payload: mem::take(&mut e.payload).into(),
                                encoding: mem::take(&mut e.encoding).into(),
                                #[cfg(feature = "unstable")]
                                timestamp_stack: msg
                                    .ext_ts_stack
                                    .as_ref()
                                    .and_then(|ts| TimestampStack::try_from(&ts.ts_stack).ok()),
                            }),
                            #[cfg(feature = "unstable")]
                            replier_id: mem::take(&mut msg.ext_respid).map(|rid| {
                                zenoh_protocol::core::EntityGlobalIdProto {
                                    zid: rid.zid,
                                    eid: rid.eid,
                                }
                            }),
                        };
                        callback.0.call(new_reply);
                    }
                    None => {
                        tracing::warn!("Received ReplyData for unknown Query: {}", msg.rid);
                    }
                }
            }
            ResponseBody::Reply(m) => {
                let mut state = zwrite!(self.0.state);
                if state.primitives.is_none() {
                    return; // Session closing or closed
                }
                let key_expr = match state.remote_key_to_expr(&msg.wire_expr) {
                    Ok(key) => key.into_owned(),
                    Err(e) => {
                        error!("Received ReplyData for unknown key_expr: {}", e);
                        return;
                    }
                };
                match state.queries.get_mut(&msg.rid) {
                    Some(query) => {
                        if !query.parameters.contains_key(REPLY_KEY_EXPR_ANY_SEL_PARAM)
                            && !query.key_expr.intersects(&key_expr)
                        {
                            tracing::warn!(
                                "Received Reply for `{}` from `{:?}`, which didn't match query `{}?{}`: dropping Reply.",
                                key_expr,
                                msg.ext_respid,
                                query.key_expr,
                                query.parameters
                            );
                            return;
                        }
                        let new_reply = Reply {
                            result: Ok(Sample::from_push(
                                key_expr.into_owned(),
                                msg.ext_qos,
                                &mut m.payload,
                                #[cfg(feature = "unstable")]
                                Reliability::Reliable,
                                #[cfg(feature = "unstable")]
                                mem::take(&mut msg.ext_ts_stack).map(|ts| ts.ts_stack),
                            )),
                            #[cfg(feature = "unstable")]
                            replier_id: mem::take(&mut msg.ext_respid).map(|rid| {
                                zenoh_protocol::core::EntityGlobalIdProto {
                                    zid: rid.zid,
                                    eid: rid.eid,
                                }
                            }),
                        };

                        let callback =
                            match query.reception_mode {
                                ConsolidationMode::None => Some((
                                    (query.callback.clone(), query._retained_capacity.clone()),
                                    new_reply,
                                )),
                                ConsolidationMode::Monotonic => {
                                    match query.replies.as_ref().unwrap().get(
                                        new_reply.result.as_ref().unwrap().key_expr.as_keyexpr(),
                                    ) {
                                        Some(reply) => {
                                            if new_reply.result.as_ref().unwrap().timestamp
                                                >= reply.result.as_ref().unwrap().timestamp
                                            {
                                                query.replies.as_mut().unwrap().insert(
                                                    new_reply
                                                        .result
                                                        .as_ref()
                                                        .unwrap()
                                                        .key_expr
                                                        .clone()
                                                        .into(),
                                                    new_reply.clone(),
                                                );
                                                Some((
                                                    (
                                                        query.callback.clone(),
                                                        query._retained_capacity.clone(),
                                                    ),
                                                    new_reply,
                                                ))
                                            } else {
                                                None
                                            }
                                        }
                                        None => {
                                            query.replies.as_mut().unwrap().insert(
                                                new_reply
                                                    .result
                                                    .as_ref()
                                                    .unwrap()
                                                    .key_expr
                                                    .clone()
                                                    .into(),
                                                new_reply.clone(),
                                            );
                                            Some((
                                                (
                                                    query.callback.clone(),
                                                    query._retained_capacity.clone(),
                                                ),
                                                new_reply,
                                            ))
                                        }
                                    }
                                }
                                ConsolidationMode::Auto | ConsolidationMode::Latest => {
                                    match query.replies.as_ref().unwrap().get(
                                        new_reply.result.as_ref().unwrap().key_expr.as_keyexpr(),
                                    ) {
                                        Some(reply) => {
                                            if new_reply.result.as_ref().unwrap().timestamp
                                                >= reply.result.as_ref().unwrap().timestamp
                                            {
                                                query.replies.as_mut().unwrap().insert(
                                                    new_reply
                                                        .result
                                                        .as_ref()
                                                        .unwrap()
                                                        .key_expr
                                                        .clone()
                                                        .into(),
                                                    new_reply,
                                                );
                                            }
                                        }
                                        None => {
                                            query.replies.as_mut().unwrap().insert(
                                                new_reply
                                                    .result
                                                    .as_ref()
                                                    .unwrap()
                                                    .key_expr
                                                    .clone()
                                                    .into(),
                                                new_reply,
                                            );
                                        }
                                    };
                                    None
                                }
                            };
                        std::mem::drop(state);
                        if let Some((callback, new_reply)) = callback {
                            callback.0.call(new_reply);
                        }
                    }
                    None => {
                        tracing::warn!("Received ReplyData for unknown Query: {}", msg.rid);
                    }
                }
            }
        }
    }

    fn send_response_final(&self, msg: &mut ResponseFinal) {
        trace!("recv ResponseFinal {:?}", msg);
        let mut state = zwrite!(self.0.state);
        if state.primitives.is_none() {
            return; // Session closing or closed
        }
        match state.queries.get_mut(&msg.rid) {
            Some(query) => {
                query.nb_final -= 1;
                if query.nb_final == 0 {
                    let query = state.queries.remove(&msg.rid).unwrap();
                    std::mem::drop(state);
                    if query.reception_mode == ConsolidationMode::Latest {
                        for (_, reply) in query.replies.unwrap().into_iter() {
                            query.callback.call(reply);
                        }
                    }
                    trace!("Close query {}", msg.rid);
                }
            }
            None => {
                warn!("Received ResponseFinal for unknown Request: {}", msg.rid);
            }
        }
    }

    fn send_close(&self) {
        trace!("recv Close");
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl crate::net::primitives::EPrimitives for WeakSession {
    #[inline]
    fn send_interest(&self, ctx: crate::net::routing::RoutingContext<&mut Interest>) -> bool {
        (self as &dyn Primitives).send_interest(ctx.msg);
        false
    }

    #[inline]
    fn send_declare(&self, ctx: crate::net::routing::RoutingContext<&mut Declare>) -> bool {
        (self as &dyn Primitives).send_declare(ctx.msg);
        false
    }

    #[inline]
    fn send_push(&self, msg: &mut Push, reliability: Reliability) -> bool {
        (self as &dyn Primitives).send_push(msg, reliability);
        false
    }

    #[inline]
    fn send_request(&self, msg: &mut Request) -> bool {
        (self as &dyn Primitives).send_request(msg);
        false
    }

    #[inline]
    fn send_response(&self, msg: &mut Response) -> bool {
        (self as &dyn Primitives).send_response(msg);
        false
    }

    #[inline]
    fn send_response_final(&self, msg: &mut ResponseFinal) -> bool {
        (self as &dyn Primitives).send_response_final(msg);
        false
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Open a zenoh [`Session`].
///
/// # Arguments
///
/// * `config` - The [`Config`] for the zenoh session
///
/// # Examples
/// ```
/// # #[tokio::main]
/// # async fn main() {
///
/// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
/// # }
/// ```
///
/// ```
/// # #[tokio::main]
/// # async fn main() {
/// use std::str::FromStr;
/// use zenoh::session::ZenohId;
///
/// let mut config = zenoh::Config::default();
/// config.set_id(Some(ZenohId::from_str("221b72df20924c15b8794c6bdb471150").unwrap()));
/// config.connect.endpoints.set(
///     ["tcp/10.10.10.10:7447", "tcp/11.11.11.11:7447"].iter().map(|s|s.parse().unwrap()).collect());
///
/// let session = zenoh::open(config).await.unwrap();
/// # }
/// ```
pub fn open<TryIntoConfig>(config: TryIntoConfig) -> OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: std::convert::TryInto<crate::config::Config> + Send + 'static,
    <TryIntoConfig as std::convert::TryInto<crate::config::Config>>::Error: std::fmt::Debug,
{
    OpenBuilder::new(config)
}

#[derive(Default)]
pub(crate) struct SessionCloseArgs {
    pub(crate) wait_callbacks: bool,
    #[cfg(test)]
    after_transition: Option<Box<dyn FnOnce() + Send + Sync>>,
}

tokio::task_local! {
    static RETIRING_CALLBACKS: WeakSession;
}

impl SessionState {
    fn take_callbacks(&mut self) -> impl FnOnce() + Send + 'static {
        // Preserve drop order outside the lock, including matching senders
        // before subscriber callbacks. All future deliveries see the empty maps.
        let retired = (
            std::mem::take(&mut self.link_events_listeners),
            std::mem::take(&mut self.transport_events_listeners),
            std::mem::take(&mut self.matching_listeners),
            std::mem::take(&mut self.queries),
            std::mem::take(&mut self.remote_resources),
            std::mem::take(&mut self.local_resources),
            std::mem::take(&mut self.liveliness_subscribers),
            std::mem::take(&mut self.subscribers),
            std::mem::take(&mut self.queryables),
        );
        move || drop(retired)
    }
}

#[async_trait]
impl Closee for WeakSession {
    type CloseArgs = SessionCloseArgs;

    fn is_reentrant(&self) -> bool {
        RETIRING_CALLBACKS
            .try_with(|owner| Arc::ptr_eq(&owner.0, &self.0))
            .unwrap_or(false)
    }

    async fn close_inner(&self, close_args: SessionCloseArgs) {
        let (closing, retirement) = {
            let mut state = zwrite!(self.0.state);
            let retirement = state.primitives.take().map(|primitives| {
                let callbacks = state.take_callbacks();
                let (finished, retired) = tokio::sync::oneshot::channel();
                let owner = self.clone();
                state.closing = Some(
                    async move {
                        // Even an unwinding destructor releases its sender. The shared
                        // native cleanup is independent of any user destructor panic.
                        let _ = retired.await;
                        if close_args.wait_callbacks {
                            owner.0.callbacks_drop_sync_group.wait_async().await;
                        }
                        owner.0.task_controller.terminate_all_async().await;
                        if let Some(runtime) = owner.0.runtime.static_runtime() {
                            info!(zid = %runtime.zid(), "close session");
                            runtime.get_closee().close_inner(()).await;
                        } else {
                            primitives.send_close();
                        }
                    }
                    .boxed()
                    .shared(),
                );
                (callbacks, finished)
            });
            (state.closing.clone(), retirement)
        };

        #[cfg(test)]
        if let Some(observe) = close_args.after_transition {
            observe();
        }
        let first = retirement.is_some();
        let panic = retirement.and_then(|(callbacks, finished)| {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                RETIRING_CALLBACKS.sync_scope(self.clone(), callbacks);
            }));
            let _ = finished.send(());
            outcome.err()
        });
        if let Some(closing) = closing {
            closing.await;
        }
        if !first && close_args.wait_callbacks {
            self.0.callbacks_drop_sync_group.wait_async().await;
        }
        if let Some(panic) = panic {
            std::panic::resume_unwind(panic);
        }
    }
}

impl Closeable for Session {
    type TClosee = WeakSession;

    fn get_closee(&self) -> Self::TClosee {
        self.downgrade()
    }
}

#[cfg(all(test, feature = "transport_tls"))]
mod close_observers {
    use super::{
        open_tls_session, tls_configuration, Closee, MatchingStatusType, Primitives, Session,
        SessionCloseArgs,
    };
    use crate::{
        handlers::{CallbackDrop, FifoChannel, IntoHandler},
        key_expr::KeyExpr,
        matching::MatchingStatus,
        sample::Locality,
    };
    use std::{future::IntoFuture, sync::mpsc, time::Duration};
    use tokio::{sync::oneshot, time::timeout};
    use zenoh_config::WhatAmI;
    use zenoh_core::Wait;
    use zenoh_protocol::{core::Reliability, network::Push};

    fn on_listener_drop(session: &Session, close: impl FnOnce() + Send + Sync + 'static) {
        let mut close = Some(close);
        let (callback, ()) = CallbackDrop {
            callback: |_: MatchingStatus| {},
            drop: move || close.take().unwrap()(),
        }
        .into_handler();
        let listener = session
            .declare_matches_listener_inner(
                &KeyExpr::try_from("close/observers").unwrap(),
                Locality::SessionLocal,
                MatchingStatusType::Subscribers,
                callback,
                None,
            )
            .unwrap();
        drop(listener);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_closed_router_can_be_dropped_on_the_callers_thread() {
        let mut config = tls_configuration();
        config.set_mode(Some(WhatAmI::Router)).unwrap();
        let session = open_tls_session(config).start().await.unwrap();
        session.close().await.unwrap();
        drop(session);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn closed_session_cannot_accept_another_publication() {
        let session = open_tls_session(tls_configuration()).start().await.unwrap();
        let subscriber = session
            .declare_subscriber("close/publication")
            .with(FifoChannel::new(1))
            .await
            .unwrap();
        let target = session.downgrade();
        let deliver = move || {
            let mut push = Push::from(vec![42]);
            push.wire_expr = "close/publication".into();
            target.send_push_consume(&mut push, Reliability::default(), false);
        };
        deliver();
        assert!(subscriber.try_recv().unwrap().is_some());
        let closed = session.clone();
        let observer = subscriber.handler().clone();
        session
            .downgrade()
            .close_inner(SessionCloseArgs {
                wait_callbacks: false,
                after_transition: Some(Box::new(move || {
                    assert!(closed.is_closed());
                    deliver();
                    assert!(observer.try_recv().unwrap().is_none());
                })),
            })
            .await;
        assert!(subscriber.try_recv().is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_panicking_destructor_preserves_native_close_and_retry() {
        let mut config = tls_configuration();
        config
            .listen
            .endpoints
            .set(vec!["tls/127.0.0.1:0".parse().unwrap()])
            .unwrap();
        let session = open_tls_session(config).start().await.unwrap();
        let address = session.runtime().static_runtime().unwrap().get_locators()[0]
            .address()
            .as_str()
            .parse::<std::net::SocketAddr>()
            .unwrap();
        assert_eq!(
            std::net::TcpListener::bind(address).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        on_listener_drop(&session, || panic!("test callback destructor"));
        let error = session.close().await.unwrap_err();
        assert!(
            error
                .downcast_ref::<tokio::task::JoinError>()
                .is_some_and(tokio::task::JoinError::is_panic),
            "{error}"
        );
        timeout(Duration::from_secs(3), session.close().into_future())
            .await
            .unwrap()
            .unwrap();
        let _rebound = std::net::TcpListener::bind(address).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn two_callback_destructors_can_close_their_own_session() {
        let session = open_tls_session(tls_configuration()).start().await.unwrap();
        let (report, reports) = mpsc::channel();
        for _ in 0..2 {
            let closing = session.clone();
            let report = report.clone();
            on_listener_drop(&session, move || {
                report.send(closing.close().wait()).unwrap();
            });
        }
        timeout(Duration::from_secs(3), session.close().into_future())
            .await
            .unwrap()
            .unwrap();
        for _ in 0..2 {
            reports.try_recv().unwrap().unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn another_close_waits_until_the_subscriber_channel_is_retired() {
        let session = open_tls_session(tls_configuration()).start().await.unwrap();
        let subscriber = session
            .declare_subscriber("close/channel")
            .with(FifoChannel::new(1))
            .await
            .unwrap();
        let (entered, inside_callback) = oneshot::channel();
        let (release, held) = mpsc::sync_channel(1);
        let held = std::sync::Mutex::new(held);
        on_listener_drop(&session, move || {
            entered.send(()).unwrap();
            tokio::task::block_in_place(|| {
                held.into_inner()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
            });
        });
        let original = tokio::spawn(session.close().into_future());
        timeout(Duration::from_secs(3), inside_callback)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(subscriber.try_recv(), Ok(None)));
        let retry = session.close().into_future();
        tokio::pin!(retry);
        let early = timeout(Duration::from_millis(100), &mut retry).await;
        release.send(()).unwrap();
        assert!(
            early.is_err(),
            "another caller observed close while the subscriber was still live"
        );
        timeout(Duration::from_secs(3), retry)
            .await
            .unwrap()
            .unwrap();
        original.await.unwrap().unwrap();
        assert!(subscriber.try_recv().is_err());
    }
}

#[cfg(test)]
mod matching_capacity {
    use std::{sync::Arc, time::Duration};

    use tokio::{sync::mpsc, time::timeout};
    use zenoh_config::Config;
    use zenoh_core::Wait;

    use crate::{
        handlers::{Callback, CallbackDrop, IntoHandler},
        key_expr::KeyExpr,
        matching::MatchingStatus,
        sample::Locality,
    };

    use super::MatchingStatusType;

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn retiring_idle_matching_listener_allows_session_close_from_callback_drop() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        let session = crate::open(config).await.unwrap();
        let key = KeyExpr::try_from("matching/capacity/idle").unwrap();
        let (reports, mut closed) = mpsc::unbounded_channel();
        let closing_session = session.clone();
        let (callback, ()) = CallbackDrop {
            callback: |_: MatchingStatus| {},
            drop: move || {
                let result = closing_session.close().wait();
                reports.send(result).unwrap();
            },
        }
        .into_handler();
        let listener = session
            .declare_matches_listener_inner(
                &key,
                Locality::SessionLocal,
                MatchingStatusType::Subscribers,
                callback,
                None,
            )
            .unwrap();
        let id = listener.id;
        drop(listener);

        let retired = session.undeclare_matches_listener_inner(id);
        let closed = closed.try_recv();

        assert!(retired.is_ok(), "{retired:?}");
        assert!(matches!(closed, Ok(Ok(()))), "{closed:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn matching_changes_share_one_pending_observation() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        let session = crate::open(config).await.unwrap();
        let key = "matching/capacity/subscriber";
        let key_expr = KeyExpr::try_from(key).unwrap();
        let (observations, mut received) = mpsc::unbounded_channel();
        let listener = session
            .declare_matches_listener_inner(
                &key_expr,
                Locality::SessionLocal,
                MatchingStatusType::Subscribers,
                Callback::from(move |status: MatchingStatus| {
                    observations.send(status.matching()).unwrap();
                }),
                None,
            )
            .unwrap();
        let (remaining_subscriber, additional_owners) = {
            let observation = listener.current.lock().unwrap();
            let baseline = Arc::strong_count(&listener);
            let remaining = session
                .declare_subscriber(key)
                .allowed_origin(Locality::SessionLocal)
                .wait()
                .unwrap();
            // The last change is a removal, with a matching subscriber still present.
            for _ in 0..4 {
                let subscriber = session
                    .declare_subscriber(key)
                    .allowed_origin(Locality::SessionLocal)
                    .wait()
                    .unwrap();
                subscriber.undeclare().wait().unwrap();
            }
            let retained = Arc::strong_count(&listener);
            drop(observation);
            (remaining, retained.saturating_sub(baseline))
        };

        let wait = Duration::from_secs(10);
        let matching = timeout(wait, received.recv()).await;
        let subscriber_retired = remaining_subscriber.undeclare().await;
        let absent = timeout(wait, received.recv()).await;
        let listener_retired = session.undeclare_matches_listener_inner(listener.id);
        drop(listener);
        let closed = session.close().await;
        let callback_retired = timeout(wait, received.recv()).await;

        assert!(matches!(matching, Ok(Some(true))), "{matching:?}");
        assert!(subscriber_retired.is_ok(), "{subscriber_retired:?}");
        assert!(matches!(absent, Ok(Some(false))), "{absent:?}");
        assert!(listener_retired.is_ok(), "{listener_retired:?}");
        assert!(closed.is_ok(), "{closed:?}");
        assert!(matches!(callback_retired, Ok(None)), "{callback_retired:?}");
        assert!(
            additional_owners <= 1,
            "one matching listener retained {additional_owners} pending observation owners"
        );
    }
}

#[cfg(test)]
mod query_identifiers {
    use std::{
        mem,
        sync::{atomic::Ordering, Arc, Mutex},
        time::Duration,
    };

    use zenoh_config::Config;
    use zenoh_core::zwrite;
    use zenoh_protocol::network::RequestId;

    use crate::{
        handlers::CallbackDrop,
        query::{ConsolidationMode, Query, Reply},
        sample::Locality,
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn accepted_queries_keep_their_reply_consumer_at_identifier_exhaustion() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        let session = crate::open(config).await.unwrap();
        let key_expr = "query/identifier/retained";
        let queries = Arc::new(Mutex::new(Vec::<Query>::new()));
        let received_queries = queries.clone();
        let queryable = session
            .declare_queryable(key_expr)
            .allowed_origin(Locality::SessionLocal)
            .callback(move |query| received_queries.lock().unwrap().push(query))
            .await
            .unwrap();
        let replies = Arc::new(Mutex::new(Vec::<(u8, Reply)>::new()));
        let completions = Arc::new(Mutex::new(Vec::<u8>::new()));
        let mut request_receipts = Vec::new();
        for marker in *b"ABCDE" {
            if marker == b'B' {
                // Accelerate the actual private allocator to its last usable ID.
                // A's real native Query and callback remain live throughout.
                let state = zwrite!(session.0.state);
                state
                    .qid_counter
                    .store(RequestId::MAX - 1, Ordering::SeqCst);
                drop(state);
            }
            let received_replies = replies.clone();
            let completed_queries = completions.clone();
            let issued = session
                .get(key_expr)
                .allowed_destination(Locality::SessionLocal)
                .consolidation(ConsolidationMode::None)
                .timeout(Duration::from_secs(60))
                .payload(vec![marker])
                .with(CallbackDrop {
                    callback: move |reply: Reply| {
                        received_replies.lock().unwrap().push((marker, reply));
                    },
                    drop: move || completed_queries.lock().unwrap().push(marker),
                })
                .await;
            request_receipts.push((marker, issued));
        }
        let (next_identifier, pending_queries) = {
            let state = zwrite!(session.0.state);
            (
                state.qid_counter.load(Ordering::SeqCst),
                state.queries.len(),
            )
        };
        let native_queries = {
            let mut queued = queries.lock().unwrap();
            mem::take(&mut *queued)
        };
        let native_identifiers: Vec<_> =
            native_queries.iter().map(|query| query.inner.qid).collect();
        let mut reply_receipts = Vec::new();
        for query in &native_queries {
            let request_payload = query.payload().map(|payload| payload.to_bytes());
            let replied = match request_payload {
                Some(request_bytes) => Some(query.reply(key_expr, request_bytes.to_vec()).await),
                None => None,
            };
            reply_receipts.push(replied);
        }
        // The native queries issue their actual finals when their last owners
        // are discharged. Session close also acquires the retained timer tasks.
        drop(native_queries);
        let queryable_retirement = queryable.undeclare().await;
        let session_close = session.close().await;

        let expected_replies: Vec<_> = request_receipts
            .iter()
            .filter(|(_, receipt)| receipt.is_ok())
            .map(|(marker, _)| (*marker, vec![*marker]))
            .collect();
        let reply_originals = replies.lock().unwrap();
        let actual_replies: Vec<_> = reply_originals
            .iter()
            .map(|(consumer, reply)| {
                (
                    *consumer,
                    reply.result().unwrap().payload().to_bytes().to_vec(),
                )
            })
            .collect();
        let mut completion_receipts = completions.lock().unwrap();
        completion_receipts.sort_unstable();
        assert!(queryable_retirement.is_ok());
        assert!(session_close.is_ok());
        assert!(request_receipts[0].1.is_ok());
        assert!(reply_receipts
            .iter()
            .all(|receipt| matches!(receipt, Some(Ok(())))));
        assert_eq!(
            actual_replies, expected_replies,
            "accepted query reply consumers must remain distinct"
        );
        assert_eq!(completion_receipts.as_slice(), b"ABCDE");
        assert!(request_receipts[1].1.is_ok());
        assert!(request_receipts[2..]
            .iter()
            .all(|(_, receipt)| receipt.is_err()));
        assert_eq!(native_identifiers, vec![0, RequestId::MAX - 1]);
        assert_eq!(pending_queries, 2);
        assert_eq!(next_identifier, RequestId::MAX);
    }
}

#[cfg(test)]
mod query_retirement {
    use std::{
        mem,
        num::NonZeroUsize,
        panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
        sync::{atomic::Ordering, Arc, Mutex},
        thread,
        time::Duration,
    };

    use tokio::{
        runtime::Handle,
        sync::{oneshot, Semaphore, TryAcquireError},
    };
    use zenoh_config::{Config, ModeDependentValue};
    use zenoh_core::{zwrite, Wait};
    use zenoh_protocol::network::{RequestId, ResponseFinal};
    use zenoh_runtime::ZRuntime;

    use crate::{
        handlers::CallbackDrop,
        net::{primitives::Primitives, runtime::RUNTIME_CONSTRUCTION_ENTRIES},
        query::{ConsolidationMode, Query, Reply},
        sample::Locality,
    };

    use super::{Session, SessionClosedError};

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn retired_queriers_release_timeouts_while_native_queries_are_retained() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        let session = crate::open(config).await.unwrap();
        let survivor = session
            .declare_queryable("query/retirement/survivor")
            .allowed_origin(Locality::SessionLocal)
            .await
            .unwrap();
        let baseline_owners = Arc::strong_count(&session.0);
        let key_expr = "query/retirement/querier";
        let queries = Arc::new(Mutex::new(Vec::<Query>::new()));
        let received_queries = queries.clone();
        let queryable = session
            .declare_queryable(key_expr)
            .allowed_origin(Locality::SessionLocal)
            .callback(move |query| received_queries.lock().unwrap().push(query))
            .await
            .unwrap();
        let querier = session
            .declare_querier(key_expr)
            .allowed_destination(Locality::SessionLocal)
            .consolidation(ConsolidationMode::None)
            .timeout(Duration::from_secs(60))
            .await
            .unwrap();
        let replies = Arc::new(Mutex::new(Vec::<Reply>::new()));
        let received_replies = replies.clone();
        let completions = Arc::new(Mutex::new(Vec::<u8>::new()));
        let completed_queries = completions.clone();
        let request_receipt = querier
            .get()
            .payload(vec![b'A'])
            .with(CallbackDrop {
                callback: move |reply: Reply| received_replies.lock().unwrap().push(reply),
                drop: move || completed_queries.lock().unwrap().push(b'A'),
            })
            .await;
        let native_queries = mem::take(&mut *queries.lock().unwrap());
        let retained_queries = native_queries.len();
        let queryable_retirement = queryable.undeclare().await;
        let withdrawn_queries = zwrite!(session.0.state).queries.len();
        let withdrawn_completions = completions.lock().unwrap().len();
        let querier_retirement = querier.undeclare().await;
        let pending_queries = zwrite!(session.0.state).queries.len();
        let native_payloads: Vec<_> = native_queries
            .iter()
            .map(|query| query.payload().map(|payload| payload.to_bytes().to_vec()))
            .collect();
        let mut late_reply_receipts = Vec::new();
        for query in &native_queries {
            let replied = query.reply(key_expr, vec![b'A']).await;
            late_reply_receipts.push(replied);
        }
        // A late native send receipt does not prove delivery to a retired
        // consumer, or nonexecution of any foreign operation.
        drop(native_queries);
        let owner_retirement = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let owners = Arc::strong_count(&session.0);
                if owners == baseline_owners {
                    return owners;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        let waiting_owners = Arc::strong_count(&session.0);
        let survivor_retirement = survivor.undeclare().await;
        let session_close = session.close().await;
        let reply_originals = replies.lock().unwrap();
        let completion_receipts = completions.lock().unwrap();
        eprintln!(
            "retired querier owners: baseline={baseline_owners}, waiting={waiting_owners}, \
             pending={pending_queries}, retirement={owner_retirement:?}, \
             querier={querier_retirement:?}, undeclare={queryable_retirement:?}, \
             survivor={survivor_retirement:?}, close={session_close:?}"
        );
        assert!(querier_retirement.is_ok());
        assert!(queryable_retirement.is_ok());
        assert!(survivor_retirement.is_ok());
        assert!(session_close.is_ok());
        assert!(request_receipt.is_ok());
        assert_eq!(retained_queries, 1);
        assert_eq!(withdrawn_queries, 1);
        assert_eq!(withdrawn_completions, 0);
        assert_eq!(native_payloads, vec![Some(vec![b'A'])]);
        assert!(late_reply_receipts.iter().all(Result::is_ok));
        assert!(reply_originals.is_empty());
        assert_eq!(completion_receipts.as_slice(), b"A");
        assert_eq!(pending_queries, 0);
        assert!(
            owner_retirement.is_ok(),
            "retired querier timers must release their Session owners before the query deadline"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn completed_queries_release_their_timeout_session_owners() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        let session = crate::open(config).await.unwrap();
        let key_expr = "query/retirement/owners";
        let queries = Arc::new(Mutex::new(Vec::<Query>::new()));
        let received_queries = queries.clone();
        let queryable = session
            .declare_queryable(key_expr)
            .allowed_origin(Locality::SessionLocal)
            .callback(move |query| received_queries.lock().unwrap().push(query))
            .await
            .unwrap();
        let baseline_owners = Arc::strong_count(&session.0);
        let replies = Arc::new(Mutex::new(Vec::<(u8, Reply)>::new()));
        let completions = Arc::new(Mutex::new(Vec::<u8>::new()));
        let mut request_receipts = Vec::new();
        for marker in *b"AB" {
            let received_replies = replies.clone();
            let completed_queries = completions.clone();
            let issued = session
                .get(key_expr)
                .allowed_destination(Locality::SessionLocal)
                .consolidation(ConsolidationMode::None)
                .timeout(Duration::from_secs(60))
                .payload(vec![marker])
                .with(CallbackDrop {
                    callback: move |reply: Reply| {
                        received_replies.lock().unwrap().push((marker, reply));
                    },
                    drop: move || completed_queries.lock().unwrap().push(marker),
                })
                .await;
            request_receipts.push(issued);
        }
        let issued_owners = Arc::strong_count(&session.0);
        let native_queries = {
            let mut queued = queries.lock().unwrap();
            mem::take(&mut *queued)
        };
        let mut reply_receipts = Vec::new();
        for query in &native_queries {
            let request_payload = query.payload().map(|payload| payload.to_bytes());
            let replied = match request_payload {
                Some(request_bytes) => Some(query.reply(key_expr, request_bytes.to_vec()).await),
                None => None,
            };
            reply_receipts.push(replied);
        }
        // Discharging actual Query owners emits their finals. The pending map
        // and callback completion alone cannot establish timer retirement.
        drop(native_queries);
        let pending_queries = zwrite!(session.0.state).queries.len();
        let completed_owners = Arc::strong_count(&session.0);
        let owner_retirement = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let owners = Arc::strong_count(&session.0);
                if owners == baseline_owners {
                    return owners;
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        let waiting_owners = Arc::strong_count(&session.0);
        // Preserve the timeout's original Elapsed before close cancels and
        // joins the real tasks. Every semantic oracle runs after cleanup.
        let queryable_retirement = queryable.undeclare().await;
        let session_close = session.close().await;

        let reply_originals = replies.lock().unwrap();
        let actual_replies: Vec<_> = reply_originals
            .iter()
            .map(|(consumer, reply)| {
                (
                    *consumer,
                    reply.result().unwrap().payload().to_bytes().to_vec(),
                )
            })
            .collect();
        let mut completion_receipts = completions.lock().unwrap();
        completion_receipts.sort_unstable();
        eprintln!(
            "native query owners: baseline={baseline_owners}, issued={issued_owners}, \
             completed={completed_owners}, waiting={waiting_owners}, \
             pending={pending_queries}, retirement={owner_retirement:?}, \
             undeclare={queryable_retirement:?}, close={session_close:?}"
        );
        assert!(queryable_retirement.is_ok());
        assert!(session_close.is_ok());
        assert!(request_receipts.iter().all(Result::is_ok));
        assert!(reply_receipts
            .iter()
            .all(|receipt| matches!(receipt, Some(Ok(())))));
        assert_eq!(actual_replies, vec![(b'A', vec![b'A']), (b'B', vec![b'B'])]);
        assert_eq!(completion_receipts.as_slice(), b"AB");
        assert_eq!(pending_queries, 0);
        assert!(
            owner_retirement.is_ok(),
            "completed query timers must release their Session owners before the query deadline"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn completed_queries_retain_timeout_owners_before_net_can_poll() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        let session = crate::open(config).await.unwrap();
        let key_expr = "query/retirement/unpolled";
        let queries = Arc::new(Mutex::new(Vec::<Query>::new()));
        let received_queries = queries.clone();
        let queryable = session
            .declare_queryable(key_expr)
            .allowed_origin(Locality::SessionLocal)
            .callback(move |query| received_queries.lock().unwrap().push(query))
            .await
            .unwrap();
        let replies = Arc::new(Mutex::new(Vec::<(u8, Reply)>::new()));
        let completions = Arc::new(Mutex::new(Vec::<u8>::new()));
        let net_session = session.clone();
        let net_replies = replies.clone();
        let net_completions = completions.clone();
        // The focused process configures Net with exactly one worker. Run on
        // that SAME worker, with no await/block_in_place until every snapshot
        // is captured. Synchronous local FINAL cannot poll a queued timeout.
        let native_schedule = ZRuntime::Net.spawn(async move {
            let net_workers = Handle::current().metrics().num_workers();
            let baseline_owners = Arc::strong_count(&net_session.0);
            let mut request_receipts = Vec::new();
            let mut reply_receipts = Vec::new();
            let mut request_originals = Vec::new();
            let mut pending_before_requests = Vec::new();
            let mut inventories = Vec::new();
            let mut live_query = None;
            let mut retired_query_final = None;
            for marker in *b"BAC" {
                let pending = zwrite!(net_session.0.state).queries.len();
                let received_replies = net_replies.clone();
                let completed_queries = net_completions.clone();
                let issued = net_session
                    .get(key_expr)
                    .allowed_destination(Locality::SessionLocal)
                    .consolidation(ConsolidationMode::None)
                    .timeout(Duration::from_secs(60))
                    .payload(vec![marker])
                    .with(CallbackDrop {
                        callback: move |reply: Reply| {
                            received_replies.lock().unwrap().push((marker, reply));
                        },
                        drop: move || completed_queries.lock().unwrap().push(marker),
                    })
                    .wait();
                request_receipts.push((marker, issued));
                let registered = zwrite!(net_session.0.state).queries.len();
                pending_before_requests.push((marker, pending, registered));
                let native_query = queries.lock().unwrap().pop();
                match native_query {
                    Some(query) => {
                        let payload = query.payload().map(|bytes| bytes.to_bytes().into_owned());
                        request_originals.push((marker, Some((query.inner.qid, payload))));
                        match marker {
                            b'B' => live_query = Some(query),
                            b'A' => {
                                retired_query_final = Some(ResponseFinal {
                                    rid: query.inner.qid,
                                    ext_qos: query.inner.qos.into(),
                                    ext_tstamp: None,
                                });
                                let replied = query.reply(key_expr, vec![marker]).wait();
                                reply_receipts.push((marker, Some(replied)));
                                drop(query);
                            }
                            _ => {
                                let replied = query.reply(key_expr, vec![marker]).wait();
                                reply_receipts.push((marker, Some(replied)));
                                drop(query);
                            }
                        }
                    }
                    None => {
                        request_originals.push((marker, None));
                        reply_receipts.push((marker, None));
                    }
                }
                let pending = zwrite!(net_session.0.state).queries.len();
                inventories.push((marker, pending, Arc::strong_count(&net_session.0)));
            }
            if let Some(final_reply) = &mut retired_query_final {
                net_session.downgrade().send_response_final(final_reply);
            }
            let replay_pending = zwrite!(net_session.0.state)
                .queries
                .keys()
                .copied()
                .collect::<Vec<_>>();
            let replay_owners = Arc::strong_count(&net_session.0);
            if let Some(query) = live_query {
                let replied = query.reply(key_expr, vec![b'B']).wait();
                reply_receipts.push((b'B', Some(replied)));
                drop(query);
            }
            let final_pending = zwrite!(net_session.0.state).queries.len();
            let final_owners = Arc::strong_count(&net_session.0);
            let residual_queries = queries.lock().unwrap().len();
            (
                net_workers,
                baseline_owners,
                pending_before_requests,
                inventories,
                request_originals,
                request_receipts,
                reply_receipts,
                retired_query_final,
                replay_pending,
                replay_owners,
                final_pending,
                final_owners,
                residual_queries,
            )
        });
        let native_schedule_receipt = native_schedule.await;
        let queryable_retirement = queryable.undeclare().await;
        let session_close = session.close().await;
        // Native schedule, all actual callbacks and both cleanup owners are
        // acquired before classifying the resource inventory or consumer trace.
        assert!(queryable_retirement.is_ok());
        assert!(session_close.is_ok());
        let (
            net_workers,
            baseline_owners,
            pending_before_requests,
            inventories,
            request_originals,
            request_receipts,
            reply_receipts,
            retired_query_final,
            replay_pending,
            replay_owners,
            final_pending,
            final_owners,
            residual_queries,
        ) = native_schedule_receipt.expect("the original native schedule joined");
        assert_eq!(
            net_workers, 1,
            "the actual native Net runtime uses one worker"
        );
        eprintln!("native timeout captures: workers={net_workers}, baseline={baseline_owners}, inventories={inventories:?}, pending={pending_before_requests:?}, replay={replay_pending:?}/{replay_owners}, final={final_pending}/{final_owners}");
        assert!(request_receipts.iter().all(|(_, receipt)| receipt.is_ok()));
        assert!(reply_receipts
            .iter()
            .all(|(_, receipt)| matches!(receipt, Some(Ok(())))));
        assert_eq!(
            pending_before_requests,
            vec![(b'B', 0, 1), (b'A', 1, 2), (b'C', 1, 2)]
        );
        let issued_ids = request_originals
            .iter()
            .map(|(_, original)| original.as_ref().map(|(id, _)| *id))
            .collect::<Vec<_>>();
        assert_eq!(issued_ids.len(), 3);
        assert!(issued_ids.iter().all(Option::is_some));
        assert_ne!(issued_ids[0], issued_ids[1]);
        assert_ne!(issued_ids[0], issued_ids[2]);
        assert_ne!(issued_ids[1], issued_ids[2]);
        for (marker, original) in &request_originals {
            assert_eq!(
                original
                    .as_ref()
                    .and_then(|(_, payload)| payload.as_deref()),
                Some(&[*marker][..])
            );
        }
        assert_eq!(
            retired_query_final.as_ref().map(|reply| reply.rid),
            issued_ids[1]
        );
        let live_identifier = issued_ids[0].expect("B's actual identifier");
        assert_eq!(replay_pending, vec![live_identifier]);
        // B's QueryInner owns one additional Session reference. Once B's
        // Query is dropped, only the three unpolled timeout captures remain.
        assert_eq!(
            inventories,
            vec![
                (b'B', 1, baseline_owners + 2),
                (b'A', 1, baseline_owners + 3),
                (b'C', 1, baseline_owners + 4)
            ]
        );
        assert_eq!(replay_owners, baseline_owners + 4);
        assert_eq!(final_pending, 0);
        assert_eq!(
            final_owners,
            baseline_owners + 3,
            "a live-map budget of two misses three unpolled native Session captures"
        );
        assert_eq!(residual_queries, 0);
        let reply_originals = replies.lock().unwrap();
        let actual_replies = reply_originals
            .iter()
            .map(|(marker, reply)| {
                (
                    *marker,
                    reply
                        .result()
                        .ok()
                        .map(|sample| sample.payload().to_bytes().into_owned()),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            actual_replies,
            vec![
                (b'A', Some(vec![b'A'])),
                (b'C', Some(vec![b'C'])),
                (b'B', Some(vec![b'B']))
            ]
        );
        let completion_originals = completions.lock().unwrap();
        assert_eq!(completion_originals.as_slice(), b"ACB");
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn ended_query_returns_its_capacity_before_net_can_poll() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        config
            .set_queries_max_retained(NonZeroUsize::new(2))
            .unwrap();
        let session = crate::open(config).await.unwrap();
        let capacity = session.0.query_capacity.as_ref().unwrap().clone();
        let key_expr = "query/capacity/native-retirement";
        let queries = Arc::new(Mutex::new(Vec::<Query>::new()));
        let received_queries = queries.clone();
        let queryable = session
            .declare_queryable(key_expr)
            .allowed_origin(Locality::SessionLocal)
            .callback(move |query| received_queries.lock().unwrap().push(query))
            .await
            .unwrap();
        let replies = Arc::new(Mutex::new(Vec::<(u8, Reply)>::new()));
        let completions = Arc::new(Mutex::new(Vec::<u8>::new()));
        let net_session = session.clone();
        let net_replies = replies.clone();
        let net_completions = completions.clone();
        let net_capacity = capacity.clone();
        let net_queries = queries.clone();
        let native_schedule = ZRuntime::Net.spawn(async move {
            let workers = Handle::current().metrics().num_workers();
            let baseline_owners = Arc::strong_count(&net_session.0);
            let mut requests = Vec::new();
            let mut native_originals = Vec::new();
            let mut replies = Vec::new();
            let mut inventories = Vec::new();
            let mut permits = Vec::new();
            let mut live_query = None;
            let mut ending_query = None;
            let mut retired_final = None;
            for marker in *b"BAC" {
                let received = net_replies.clone();
                let completed = net_completions.clone();
                let request = net_session
                    .get(key_expr)
                    .allowed_destination(Locality::SessionLocal)
                    .consolidation(ConsolidationMode::None)
                    .timeout(Duration::from_secs(60))
                    .payload(vec![marker])
                    .with(CallbackDrop {
                        callback: move |reply: Reply| {
                            received.lock().unwrap().push((marker, reply))
                        },
                        drop: move || completed.lock().unwrap().push(marker),
                    })
                    .wait();
                requests.push((marker, request));
                let original = net_queries.lock().unwrap().pop();
                match original {
                    Some(query) => {
                        let id = query.inner.qid;
                        let payload = query.payload().map(|bytes| bytes.to_bytes().into_owned());
                        let permit =
                            zwrite!(net_session.0.state)
                                .queries
                                .get(&id)
                                .and_then(|query| {
                                    query._retained_capacity.as_ref().map(Arc::downgrade)
                                });
                        permits.push(permit);
                        native_originals.push((marker, Some((id, payload))));
                        match marker {
                            b'B' => live_query = Some(query),
                            _ => {
                                retired_final = Some(ResponseFinal {
                                    rid: id,
                                    ext_qos: query.inner.qos.into(),
                                    ext_tstamp: None,
                                });
                                ending_query = Some(query);
                            }
                        }
                    }
                    None => native_originals.push((marker, None)),
                }
                inventories.push((
                    marker,
                    zwrite!(net_session.0.state).queries.len(),
                    net_capacity.available_permits(),
                    Arc::strong_count(&net_session.0),
                ));
            }
            // End A only now, so C met two registered queries. Net stays blocked.
            if let Some(query) = ending_query {
                let reply = query.reply(key_expr, vec![b'A']).wait();
                replies.push((b'A', reply));
                drop(query);
            }
            if let Some(final_reply) = &mut retired_final {
                net_session.downgrade().send_response_final(final_reply);
            }
            let replay_ids = zwrite!(net_session.0.state)
                .queries
                .keys()
                .copied()
                .collect::<Vec<_>>();
            let replay_capacity = net_capacity.available_permits();
            if let Some(query) = live_query {
                let reply = query.reply(key_expr, vec![b'B']).wait();
                replies.push((b'B', reply));
                drop(query);
            }
            let final_inventory = (
                zwrite!(net_session.0.state).queries.len(),
                net_capacity.available_permits(),
                Arc::strong_count(&net_session.0),
            );
            (
                workers,
                baseline_owners,
                requests,
                native_originals,
                replies,
                inventories,
                permits,
                retired_final,
                replay_ids,
                replay_capacity,
                final_inventory,
            )
        });
        let native_schedule_receipt = native_schedule.await;
        let fresh_replies = replies.clone();
        let fresh_completions = completions.clone();
        let fresh_receipt = session
            .get(key_expr)
            .allowed_destination(Locality::SessionLocal)
            .consolidation(ConsolidationMode::None)
            .payload(vec![b'D'])
            .with(CallbackDrop {
                callback: move |reply: Reply| fresh_replies.lock().unwrap().push((b'D', reply)),
                drop: move || fresh_completions.lock().unwrap().push(b'D'),
            })
            .await;
        // Retain D's actual payload/reply before dropping its original producer
        // Query sends FINAL and retires the corresponding map registration.
        let fresh_original = queries.lock().unwrap().pop();
        let fresh_id = fresh_original.as_ref().map(|query| query.inner.qid);
        let fresh_payload = fresh_original
            .as_ref()
            .and_then(|query| query.payload().map(|bytes| bytes.to_bytes().into_owned()));
        let fresh_reply = match &fresh_original {
            Some(query) => Some(query.reply(key_expr, vec![b'D']).await),
            None => None,
        };
        drop(fresh_original);
        let queryable_retirement = queryable.undeclare().await;
        let session_close = session.close().await;
        let timeout_tasks = mem::take(&mut *session.0.query_timeout_tasks.lock().unwrap());
        let mut timeout_receipts = Vec::new();
        for task in timeout_tasks {
            timeout_receipts.push(task.await);
        }
        let final_available = capacity.available_permits();
        assert!(queryable_retirement.is_ok());
        assert!(session_close.is_ok());
        assert!(timeout_receipts.iter().all(Result::is_ok));
        let (
            workers,
            baseline,
            requests,
            originals,
            reply_receipts,
            inventories,
            permits,
            retired_final,
            replay_ids,
            replay_capacity,
            final_inventory,
        ) = native_schedule_receipt.expect("the actual native schedule joined");
        assert_eq!(workers, 1, "the actual Net runtime uses one worker");
        assert!(requests[0].1.is_ok());
        assert!(requests[1].1.is_ok());
        assert!(
            requests[2].1.is_err(),
            "capacity+1 must refuse before native admission"
        );
        assert!(matches!(
            requests[2]
                .1
                .as_ref()
                .err()
                .and_then(|cause| cause.downcast_ref::<TryAcquireError>()),
            Some(TryAcquireError::NoPermits)
        ));
        assert_eq!(originals.len(), 3);
        assert_eq!(
            originals[2],
            (b'C', None),
            "refused C never reaches the native queryable"
        );
        let b_id = originals[0].1.as_ref().map(|(id, _)| *id);
        let a_id = originals[1].1.as_ref().map(|(id, _)| *id);
        assert!(b_id.is_some());
        assert!(a_id.is_some());
        assert_ne!(b_id, a_id);
        assert_eq!(
            originals[0]
                .1
                .as_ref()
                .and_then(|(_, value)| value.as_deref()),
            Some(&b"B"[..])
        );
        assert_eq!(
            originals[1]
                .1
                .as_ref()
                .and_then(|(_, value)| value.as_deref()),
            Some(&b"A"[..])
        );
        assert_eq!(retired_final.as_ref().map(|reply| reply.rid), a_id);
        assert_eq!(replay_ids.as_slice(), &[b_id.unwrap()]);
        assert_eq!(
            replay_capacity, 1,
            "A returns its slot once; its replayed FINAL returns no other"
        );
        assert_eq!(
            inventories,
            vec![
                (b'B', 1, 1, baseline + 2),
                (b'A', 2, 0, baseline + 4),
                (b'C', 2, 0, baseline + 4)
            ]
        );
        assert_eq!(
            final_inventory,
            (0, 2, baseline + 2),
            "both slots are free while Net has not polled either timeout task"
        );
        assert!(
            permits.iter().all(|permit| permit
                .as_ref()
                .is_some_and(|permit| permit.strong_count() == 0)),
            "both original shared permits retire before capacity reuse"
        );
        assert!(fresh_receipt.is_ok());
        assert!(fresh_id.is_some());
        assert_ne!(fresh_id, b_id);
        assert_ne!(fresh_id, a_id);
        assert_eq!(fresh_payload.as_deref(), Some(&b"D"[..]));
        assert!(matches!(fresh_reply, Some(Ok(()))));
        assert!(reply_receipts.iter().all(|(_, receipt)| receipt.is_ok()));
        let actual_replies = replies
            .lock()
            .unwrap()
            .iter()
            .map(|(marker, reply)| {
                (
                    *marker,
                    reply
                        .result()
                        .ok()
                        .map(|sample| sample.payload().to_bytes().into_owned()),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            actual_replies,
            vec![
                (b'A', Some(vec![b'A'])),
                (b'B', Some(vec![b'B'])),
                (b'D', Some(vec![b'D']))
            ]
        );
        let mut actual_completions = completions.lock().unwrap().clone();
        actual_completions.sort_unstable();
        assert_eq!(actual_completions, b"ABCD");
        assert_eq!(final_available, 2);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn rejected_query_keeps_capacity_through_callback_destruction() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        config
            .set_queries_max_retained(NonZeroUsize::new(1))
            .unwrap();
        let session = crate::open(config).await.unwrap();
        let capacity = session.0.query_capacity.as_ref().unwrap().clone();
        zwrite!(session.0.state)
            .qid_counter
            .store(RequestId::MAX, Ordering::SeqCst);
        let callback_receipt = Arc::new(Mutex::new(None));
        let observed = callback_receipt.clone();
        let callback_session = session.clone();
        let callback_capacity = capacity.clone();
        let rejected = session
            .get("query/capacity/rejected-original")
            .allowed_destination(Locality::SessionLocal)
            .with(CallbackDrop {
                callback: |_: Reply| panic!("a refused query cannot reply"),
                drop: move || {
                    let retained_capacity = callback_capacity.available_permits();
                    // Exercise actual reentrant admission, rather than infer that
                    // the owning state lock was released before this destructor.
                    let reentrant = callback_session
                        .get("query/capacity/reentrant")
                        .allowed_destination(Locality::SessionLocal)
                        .wait();
                    *observed.lock().unwrap() = Some((retained_capacity, reentrant));
                },
            })
            .await;
        let after_destruction = capacity.available_permits();
        let pending_queries = zwrite!(session.0.state).queries.len();
        let timeout_tasks = mem::take(&mut *session.0.query_timeout_tasks.lock().unwrap());
        let spawned_tasks = timeout_tasks.len();
        let mut timeout_receipts = Vec::new();
        for task in timeout_tasks {
            timeout_receipts.push(task.await);
        }
        let session_close = session.close().await;
        assert!(session_close.is_ok());
        assert!(timeout_receipts.iter().all(Result::is_ok));
        let callback_original = callback_receipt.lock().unwrap();
        let (retained_capacity, reentrant) = callback_original
            .as_ref()
            .expect("the actual rejected callback destructor completed");
        assert_eq!(
            *retained_capacity, 0,
            "a reserved unit must remain held through rejected callback destruction"
        );
        assert!(rejected.as_ref().err().is_some_and(|error| error
            .to_string()
            .starts_with("Query identifier space exhausted")));
        assert!(matches!(
            reentrant
                .as_ref()
                .err()
                .and_then(|cause| cause.downcast_ref::<TryAcquireError>()),
            Some(TryAcquireError::NoPermits)
        ));
        assert_eq!(after_destruction, 1);
        assert_eq!(pending_queries, 0);
        assert_eq!(spawned_tasks, 0);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn aborted_timeout_keeps_the_live_query_capacity_reserved() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        config
            .set_queries_max_retained(NonZeroUsize::new(1))
            .unwrap();
        let session = crate::open(config).await.unwrap();
        let capacity = session.0.query_capacity.as_ref().unwrap().clone();
        let queryable = session
            .declare_queryable("query/capacity/aborted")
            .allowed_origin(Locality::SessionLocal)
            .await
            .unwrap();
        let replies = session
            .get("query/capacity/aborted")
            .allowed_destination(Locality::SessionLocal)
            .consolidation(ConsolidationMode::None)
            .payload(*b"A")
            .timeout(Duration::from_secs(60))
            .await;
        let query = queryable.recv_async().await;
        let task = session.0.query_timeout_tasks.lock().unwrap().pop().unwrap();
        task.abort();
        let aborted_timeout = task.await;
        let live_inventory = (
            zwrite!(session.0.state).queries.len(),
            capacity.available_permits(),
        );
        let refused = session
            .get("query/capacity/aborted")
            .allowed_destination(Locality::SessionLocal)
            .payload(*b"C")
            .await;
        let rejected_delivery = queryable.try_recv();
        let native_payload = query
            .as_ref()
            .ok()
            .and_then(|query| query.payload().map(|bytes| bytes.to_bytes().into_owned()));
        let reply = query
            .as_ref()
            .ok()
            .map(|query| query.reply("query/capacity/aborted", *b"A").wait());
        drop(query);
        let released_capacity = capacity.available_permits();
        let fresh = session
            .get("query/capacity/aborted")
            .allowed_destination(Locality::SessionLocal)
            .payload(*b"D")
            .await;
        let fresh_query = queryable.try_recv();
        let fresh_payload = fresh_query.as_ref().ok().and_then(|query| {
            query
                .as_ref()
                .and_then(|query| query.payload().map(|bytes| bytes.to_bytes().into_owned()))
        });
        let fresh_reply = fresh_query.as_ref().ok().and_then(|query| {
            query
                .as_ref()
                .map(|query| query.reply("query/capacity/aborted", *b"D").wait())
        });
        drop(fresh_query);
        let declaration_retirement = queryable.undeclare().await;
        let closed = session.close().await;
        let remaining_tasks = mem::take(&mut *session.0.query_timeout_tasks.lock().unwrap());
        let mut remaining_receipts = Vec::new();
        for task in remaining_tasks {
            remaining_receipts.push(task.await);
        }
        let original_delivery = replies.as_ref().ok().map(|receiver| receiver.try_recv());
        let fresh_delivery = fresh.as_ref().ok().map(|receiver| receiver.try_recv());
        assert!(declaration_retirement.is_ok());
        assert!(closed.is_ok());
        assert!(matches!(&aborted_timeout, Err(error) if error.is_cancelled()));
        assert_eq!(
            live_inventory,
            (1, 0),
            "aborting the actual timeout cannot free a live map owner"
        );
        assert!(matches!(
            refused
                .as_ref()
                .err()
                .and_then(|cause| cause.downcast_ref::<TryAcquireError>()),
            Some(TryAcquireError::NoPermits)
        ));
        assert!(matches!(rejected_delivery, Ok(None)));
        assert_eq!(native_payload.as_deref(), Some(&b"A"[..]));
        assert!(matches!(reply, Some(Ok(()))));
        assert!(replies.is_ok());
        assert_eq!(released_capacity, 1);
        assert!(fresh.is_ok());
        assert_eq!(fresh_payload.as_deref(), Some(&b"D"[..]));
        assert!(matches!(fresh_reply, Some(Ok(()))));
        for (delivery, expected) in [(&original_delivery, b'A'), (&fresh_delivery, b'D')] {
            let original = delivery
                .as_ref()
                .and_then(|receipt| receipt.as_ref().ok())
                .and_then(Option::as_ref);
            let payload = original
                .and_then(|reply| reply.result().ok())
                .map(|sample| sample.payload().to_bytes().into_owned());
            assert_eq!(payload.as_deref(), Some(&[expected][..]));
        }
        assert!(remaining_receipts.iter().all(Result::is_ok));
        assert_eq!(capacity.available_permits(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn timeout_callback_unwind_destroys_originals_before_capacity_reuse() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        config
            .set_queries_max_retained(NonZeroUsize::new(1))
            .unwrap();
        let session = crate::open(config).await.unwrap();
        let capacity = session.0.query_capacity.as_ref().unwrap().clone();
        let queryable = session
            .declare_queryable("query/capacity/unwind")
            .allowed_origin(Locality::SessionLocal)
            .await
            .unwrap();
        let callback_original = Arc::new(b'A');
        let original_weak = Arc::downgrade(&callback_original);
        let observed = Arc::new(Mutex::new(Vec::new()));
        let observed_replies = observed.clone();
        let destructor_capacity = capacity.clone();
        let destructor_observation = Arc::new(Mutex::new(None));
        let destruction = destructor_observation.clone();
        let mut panic_original = Some(Box::new(b'P'));
        let panic_pointer = panic_original.as_ref().unwrap().as_ref() as *const u8 as usize;
        let request = session
            .get("query/capacity/unwind")
            .allowed_destination(Locality::SessionLocal)
            .payload(*b"A")
            .timeout(Duration::ZERO)
            .with(CallbackDrop {
                callback: move |reply: Reply| {
                    observed_replies
                        .lock()
                        .unwrap()
                        .push((*callback_original, reply))
                },
                drop: move || {
                    *destruction.lock().unwrap() = Some(destructor_capacity.available_permits());
                    let original = panic_original
                        .take()
                        .expect("the destructor owns its one original panic");
                    resume_unwind(original);
                },
            })
            .await;
        let query = queryable.recv_async().await;
        let task = session.0.query_timeout_tasks.lock().unwrap().pop().unwrap();
        let timeout_receipt = task.await;
        let after_unwind = (original_weak.strong_count(), capacity.available_permits());
        let original_payload = query
            .as_ref()
            .ok()
            .and_then(|query| query.payload().map(|bytes| bytes.to_bytes().into_owned()));
        let producer_retirement = catch_unwind(AssertUnwindSafe(|| drop(query)));
        let fresh = session
            .get("query/capacity/unwind")
            .allowed_destination(Locality::SessionLocal)
            .payload(*b"D")
            .await;
        let fresh_query = queryable.try_recv();
        let fresh_payload = fresh_query.as_ref().ok().and_then(|query| {
            query
                .as_ref()
                .and_then(|query| query.payload().map(|bytes| bytes.to_bytes().into_owned()))
        });
        let fresh_reply = fresh_query.as_ref().ok().and_then(|query| {
            query
                .as_ref()
                .map(|query| query.reply("query/capacity/unwind", *b"D").wait())
        });
        drop(fresh_query);
        let declaration_retirement = queryable.undeclare().await;
        let closed = session.close().await;
        let remaining_tasks = mem::take(&mut *session.0.query_timeout_tasks.lock().unwrap());
        let mut remaining_receipts = Vec::new();
        for task in remaining_tasks {
            remaining_receipts.push(task.await);
        }
        assert!(declaration_retirement.is_ok());
        assert!(closed.is_ok());
        assert!(request.is_ok());
        assert_eq!(original_payload.as_deref(), Some(&b"A"[..]));
        assert_eq!(*destructor_observation.lock().unwrap(), Some(0));
        assert_eq!(
            after_unwind,
            (0, 1),
            "native callback and timeout captures retire before capacity reuse"
        );
        assert!(producer_retirement.is_ok());
        assert!(fresh.is_ok());
        assert_eq!(fresh_payload.as_deref(), Some(&b"D"[..]));
        assert!(matches!(fresh_reply, Some(Ok(()))));
        assert!(remaining_receipts.iter().all(Result::is_ok));
        let original_replies = observed.lock().unwrap();
        assert_eq!(original_replies.len(), 1);
        assert_eq!(original_replies[0].0, b'A');
        assert!(original_replies[0].1.result().is_err());
        let original_join_error = timeout_receipt.expect_err("the original timeout task panicked");
        assert!(original_join_error.is_panic());
        let native_panic_original = original_join_error.into_panic();
        let native_panic_pointer = native_panic_original.as_ref() as *const _ as *const () as usize;
        assert_eq!(
            native_panic_pointer, panic_pointer,
            "the original opaque panic allocation survives joining"
        );
    }

    #[derive(Clone, Copy)]
    enum ActiveReplyKind {
        Error,
        Unconsolidated,
        MonotonicFirst,
        MonotonicNewer,
        Latest,
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn active_reply_callback_retains_its_original_query_capacity() {
        active_reply_callback_retirement(ActiveReplyKind::Unconsolidated).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn active_error_reply_callback_retains_its_original_query_capacity() {
        active_reply_callback_retirement(ActiveReplyKind::Error).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn active_first_monotonic_reply_callback_retains_its_original_query_capacity() {
        active_reply_callback_retirement(ActiveReplyKind::MonotonicFirst).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn active_newer_monotonic_reply_callback_retains_its_original_query_capacity() {
        active_reply_callback_retirement(ActiveReplyKind::MonotonicNewer).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn active_latest_reply_callback_retains_its_original_query_capacity() {
        active_reply_callback_retirement(ActiveReplyKind::Latest).await;
    }

    async fn active_reply_callback_retirement(reply_kind: ActiveReplyKind) {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        config
            .set_queries_max_retained(NonZeroUsize::new(1))
            .unwrap();
        config
            .timestamping
            .set_enabled(Some(ModeDependentValue::Unique(true)))
            .unwrap();
        let session = crate::open(config).await.unwrap();
        let timestamps = (session.new_timestamp(), session.new_timestamp());
        let capacity = session.0.query_capacity.as_ref().unwrap().clone();
        let key_expr = "query/capacity/active-reply";
        let queryable = session
            .declare_queryable(key_expr)
            .allowed_origin(Locality::SessionLocal)
            .await
            .unwrap();
        let (entered, entry) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let entered = Mutex::new(Some(entered));
        let released = Mutex::new(Some(released));
        let prefix_replies = Arc::new(Mutex::new(Vec::new()));
        let prefix_observations = prefix_replies.clone();
        let callback_receipts = Arc::new(Mutex::new(None));
        let callback_observations = callback_receipts.clone();
        let marker = Arc::new(Box::new(*b"A"));
        let original_marker = Arc::downgrade(&marker);
        let mut marker = Some(marker);
        let initial = session
            .get(key_expr)
            .allowed_destination(Locality::SessionLocal)
            .consolidation(match reply_kind {
                ActiveReplyKind::Error | ActiveReplyKind::Unconsolidated => ConsolidationMode::None,
                ActiveReplyKind::MonotonicFirst | ActiveReplyKind::MonotonicNewer => {
                    ConsolidationMode::Monotonic
                }
                ActiveReplyKind::Latest => ConsolidationMode::Latest,
            })
            .timeout(Duration::from_secs(60))
            .payload(*b"A")
            .with(CallbackDrop {
                callback: move |reply: Reply| {
                    match reply.result() {
                        Ok(sample) if sample.payload().to_bytes().as_ref() == b"P" => {
                            prefix_observations.lock().unwrap().push(reply);
                            return;
                        }
                        Ok(_) | Err(_) => {}
                    }
                    #[expect(
                        clippy::result_large_err,
                        reason = "Retain the original native Reply if notification is refused"
                    )]
                    let publication = entered
                        .lock()
                        .unwrap()
                        .take()
                        .map(|sender| sender.send(reply));
                    let permission = released
                        .lock()
                        .unwrap()
                        .take()
                        .map(|receiver| receiver.blocking_recv());
                    *callback_observations.lock().unwrap() = Some((publication, permission));
                },
                drop: move || drop(marker.take()),
            })
            .await;
        let producer = queryable.recv_async().await.unwrap();
        let actual_id = producer.inner.qid;
        let actual_payload = producer
            .payload()
            .map(|bytes| bytes.to_bytes().into_owned());
        let mut final_reply = ResponseFinal {
            rid: actual_id,
            ext_qos: producer.inner.qos.into(),
            ext_tstamp: None,
        };
        let reply_producer = thread::spawn(move || {
            let prefix = match reply_kind {
                ActiveReplyKind::MonotonicNewer => Some(
                    producer
                        .reply(key_expr, *b"P")
                        .timestamp(timestamps.0)
                        .wait(),
                ),
                ActiveReplyKind::Error
                | ActiveReplyKind::Unconsolidated
                | ActiveReplyKind::MonotonicFirst
                | ActiveReplyKind::Latest => None,
            };
            let reply = match reply_kind {
                ActiveReplyKind::Error => producer.reply_err(*b"A").wait(),
                ActiveReplyKind::MonotonicNewer => producer
                    .reply(key_expr, *b"A")
                    .timestamp(timestamps.1)
                    .wait(),
                ActiveReplyKind::Unconsolidated
                | ActiveReplyKind::MonotonicFirst
                | ActiveReplyKind::Latest => producer
                    .reply(key_expr, *b"A")
                    .timestamp(timestamps.0)
                    .wait(),
            };
            // Latest dispatches its original reply synchronously from this native FINAL.
            drop(producer);
            (prefix, reply)
        });
        let entry_receipt = tokio::time::timeout(Duration::from_secs(1), entry).await;
        match reply_kind {
            ActiveReplyKind::Latest => {}
            ActiveReplyKind::Error
            | ActiveReplyKind::Unconsolidated
            | ActiveReplyKind::MonotonicFirst
            | ActiveReplyKind::MonotonicNewer => {
                session.downgrade().send_response_final(&mut final_reply);
            }
        }
        let timeout = session.0.query_timeout_tasks.lock().unwrap().pop().unwrap();
        if let ActiveReplyKind::Latest = reply_kind {
            // The original QueryState's cancellation guard is still held during callback.
            timeout.abort();
        }
        let timeout_receipt = timeout.await;
        let retired_inventory = (
            zwrite!(session.0.state).queries.len(),
            capacity.available_permits(),
            original_marker.strong_count(),
        );
        let blocked = session
            .get(key_expr)
            .allowed_destination(Locality::SessionLocal)
            .payload(*b"B")
            .await;
        let blocked_query = queryable.try_recv();
        let blocked_payload = blocked_query.as_ref().ok().and_then(|query| {
            query
                .as_ref()
                .and_then(|query| query.payload().map(|bytes| bytes.to_bytes().into_owned()))
        });
        let blocked_reply = blocked_query.as_ref().ok().and_then(|query| {
            query
                .as_ref()
                .map(|query| query.reply(key_expr, *b"B").wait())
        });
        drop(blocked_query);
        let release_receipt = release.send(());
        let producer_receipt = reply_producer.join();
        let retired_marker = original_marker.strong_count();
        let pending_timeouts = mem::take(&mut *session.0.query_timeout_tasks.lock().unwrap());
        let mut pending_receipts = Vec::new();
        for timeout in pending_timeouts {
            pending_receipts.push(timeout.await);
        }
        let reusable_capacity = capacity.available_permits();
        let fresh = session
            .get(key_expr)
            .allowed_destination(Locality::SessionLocal)
            .payload(*b"C")
            .await;
        let fresh_query = queryable.try_recv();
        let fresh_id = fresh_query
            .as_ref()
            .ok()
            .and_then(|query| query.as_ref().map(|query| query.inner.qid));
        let fresh_payload = fresh_query.as_ref().ok().and_then(|query| {
            query
                .as_ref()
                .and_then(|query| query.payload().map(|bytes| bytes.to_bytes().into_owned()))
        });
        let fresh_reply = fresh_query.as_ref().ok().and_then(|query| {
            query
                .as_ref()
                .map(|query| query.reply(key_expr, *b"C").wait())
        });
        drop(fresh_query);
        let declaration_retirement = queryable.undeclare().await;
        let session_retirement = session.close().await;
        let remaining_timeouts = mem::take(&mut *session.0.query_timeout_tasks.lock().unwrap());
        let mut remaining_receipts = Vec::new();
        for timeout in remaining_timeouts {
            remaining_receipts.push(timeout.await);
        }
        let fresh_delivery = fresh.as_ref().ok().map(|receiver| receiver.try_recv());
        assert!(declaration_retirement.is_ok());
        assert!(session_retirement.is_ok());
        match reply_kind {
            ActiveReplyKind::Latest => {
                assert!(matches!(&timeout_receipt, Err(cause) if cause.is_cancelled()))
            }
            ActiveReplyKind::Error
            | ActiveReplyKind::Unconsolidated
            | ActiveReplyKind::MonotonicFirst
            | ActiveReplyKind::MonotonicNewer => assert!(timeout_receipt.is_ok()),
        }
        assert!(pending_receipts.iter().all(Result::is_ok));
        assert!(remaining_receipts.iter().all(Result::is_ok));
        assert!(matches!(&producer_receipt, Ok((_, Ok(())))));
        assert!(matches!(&entry_receipt, Ok(Ok(_))));
        assert!(release_receipt.is_ok());
        assert!(initial.is_ok());
        let original_reply = entry_receipt
            .as_ref()
            .ok()
            .and_then(|receipt| receipt.as_ref().ok());
        let original_payload = original_reply.map(|reply| match (reply_kind, reply.result()) {
            (ActiveReplyKind::Error, Err(cause)) => cause.payload().to_bytes().into_owned(),
            (
                ActiveReplyKind::Unconsolidated
                | ActiveReplyKind::MonotonicFirst
                | ActiveReplyKind::MonotonicNewer
                | ActiveReplyKind::Latest,
                Ok(sample),
            ) => {
                let expected_timestamp = match reply_kind {
                    ActiveReplyKind::MonotonicNewer => timestamps.1,
                    ActiveReplyKind::Error
                    | ActiveReplyKind::Unconsolidated
                    | ActiveReplyKind::MonotonicFirst
                    | ActiveReplyKind::Latest => timestamps.0,
                };
                assert_eq!(sample.timestamp(), Some(&expected_timestamp));
                sample.payload().to_bytes().into_owned()
            }
            (ActiveReplyKind::Error, Ok(_))
            | (
                ActiveReplyKind::Unconsolidated
                | ActiveReplyKind::MonotonicFirst
                | ActiveReplyKind::MonotonicNewer
                | ActiveReplyKind::Latest,
                Err(_),
            ) => panic!("the actual reply kind differs from the native producer"),
        });
        let prefix_originals = prefix_replies.lock().unwrap();
        let prefix_send = producer_receipt
            .as_ref()
            .ok()
            .and_then(|(prefix, _)| prefix.as_ref());
        match reply_kind {
            ActiveReplyKind::MonotonicNewer => {
                assert!(matches!(prefix_send, Some(Ok(()))));
                assert_eq!(prefix_originals.len(), 1);
                let prefix = prefix_originals[0]
                    .result()
                    .expect("native prefix is a sample");
                assert_eq!(prefix.payload().to_bytes().as_ref(), b"P");
                assert_eq!(prefix.timestamp(), Some(&timestamps.0));
                assert!(timestamps.0 < timestamps.1);
            }
            ActiveReplyKind::Error
            | ActiveReplyKind::Unconsolidated
            | ActiveReplyKind::MonotonicFirst
            | ActiveReplyKind::Latest => {
                assert!(prefix_send.is_none());
                assert!(prefix_originals.is_empty());
            }
        }
        assert_eq!(original_payload.as_deref(), Some(&b"A"[..]));
        assert!(
            matches!(
                blocked
                    .as_ref()
                    .err()
                    .and_then(|cause| cause.downcast_ref::<TryAcquireError>()),
                Some(TryAcquireError::NoPermits)
            ),
            "an active native reply callback must keep its registration reserved"
        );
        assert_eq!(retired_inventory, (0, 0, 1));
        assert_eq!(retired_marker, 0);
        assert_eq!(reusable_capacity, 1);
        assert!(blocked_payload.is_none());
        assert!(blocked_reply.is_none());
        assert_eq!(actual_payload.as_deref(), Some(&b"A"[..]));
        let callback_originals = callback_receipts.lock().unwrap();
        assert!(matches!(
            callback_originals.as_ref(),
            Some((Some(Ok(())), Some(Ok(()))))
        ));
        assert!(fresh.is_ok());
        assert!(fresh_id.is_some());
        assert_ne!(fresh_id, Some(actual_id));
        assert_eq!(fresh_payload.as_deref(), Some(&b"C"[..]));
        assert!(matches!(&fresh_reply, Some(Ok(()))));
        let delivered = fresh_delivery
            .as_ref()
            .and_then(|delivery| delivery.as_ref().ok())
            .and_then(Option::as_ref);
        let delivered_payload = delivered
            .and_then(|reply| reply.result().ok())
            .map(|sample| sample.payload().to_bytes().into_owned());
        assert_eq!(delivered_payload.as_deref(), Some(&b"C"[..]));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn closed_query_capacity_preserves_native_refusal_precedence() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        config
            .set_queries_max_retained(NonZeroUsize::new(1))
            .unwrap();
        let session = crate::open(config).await.unwrap();
        let capacity = session.0.query_capacity.as_ref().unwrap().clone();
        capacity.close();
        zwrite!(session.0.state)
            .qid_counter
            .store(RequestId::MAX, Ordering::SeqCst);
        let quota_refusal = session
            .get("query/capacity/closed-quota")
            .allowed_destination(Locality::SessionLocal)
            .await;
        let pending_queries = zwrite!(session.0.state).queries.len();
        let timeout_tasks = mem::take(&mut *session.0.query_timeout_tasks.lock().unwrap());
        let spawned_tasks = timeout_tasks.len();
        let mut timeout_receipts = Vec::new();
        for task in timeout_tasks {
            timeout_receipts.push(task.await);
        }
        let session_close = session.close().await;
        let session_refusal = session
            .get("query/capacity/closed-session")
            .allowed_destination(Locality::SessionLocal)
            .await;
        assert!(session_close.is_ok());
        assert!(timeout_receipts.iter().all(Result::is_ok));
        assert!(
            matches!(
                quota_refusal
                    .as_ref()
                    .err()
                    .and_then(|cause| cause.downcast_ref::<TryAcquireError>()),
                Some(TryAcquireError::Closed)
            ),
            "closed quota precedes exhausted query identifiers"
        );
        assert!(
            matches!(
                session_refusal
                    .as_ref()
                    .err()
                    .and_then(|cause| cause.downcast_ref::<SessionClosedError>()),
                Some(SessionClosedError)
            ),
            "closed Session precedes closed quota"
        );
        assert_eq!(pending_queries, 0);
        assert_eq!(spawned_tasks, 0);
    }

    #[test]
    fn oversized_direct_config_refuses_before_runtime_construction() {
        let oversized = Semaphore::MAX_PERMITS + 1;
        let config: Config =
            serde_json::from_str(&format!("{{\"queries_max_retained\":{oversized}}}")).unwrap();
        let original_thread = thread::current().id();
        let before = RUNTIME_CONSTRUCTION_ENTRIES.with(|entries| entries.get());
        let refused = crate::open(config).wait();
        let after_refusal = RUNTIME_CONSTRUCTION_ENTRIES.with(|entries| entries.get());
        let mut valid = Config::default();
        valid.scouting.multicast.set_enabled(Some(false)).unwrap();
        valid.scouting.gossip.set_enabled(Some(false)).unwrap();
        valid.listen.endpoints.set(Vec::new()).unwrap();
        valid.connect.endpoints.set(Vec::new()).unwrap();
        valid
            .set_queries_max_retained(NonZeroUsize::new(1))
            .unwrap();
        let accepted = crate::open(valid).wait();
        let after_acceptance = RUNTIME_CONSTRUCTION_ENTRIES.with(|entries| entries.get());
        let retired = accepted.as_ref().ok().map(|session| session.close().wait());
        let completed_thread = thread::current().id();
        assert_eq!(original_thread, completed_thread);
        assert_eq!(
            after_refusal, before,
            "oversized direct Serde input must not enter RuntimeBuilder::new"
        );
        assert!(refused.is_err());
        assert!(accepted.is_ok());
        assert_eq!(after_acceptance, before + 1);
        assert!(matches!(retired, Some(Ok(()))));
    }

    #[test]
    fn invalid_advanced_init_preserves_its_original_runtime() {
        let mut config = Config::default();
        config.scouting.multicast.set_enabled(Some(false)).unwrap();
        config.scouting.gossip.set_enabled(Some(false)).unwrap();
        config.listen.endpoints.set(Vec::new()).unwrap();
        config.connect.endpoints.set(Vec::new()).unwrap();
        let session = crate::open(config).wait().unwrap();
        let runtime = session.runtime().static_runtime().unwrap().clone();
        let id_before = runtime.next_id();
        let oversized = Semaphore::MAX_PERMITS + 1;
        let invalid: Config =
            serde_json::from_str(&format!("{{\"queries_max_retained\":{oversized}}}")).unwrap();
        let configured_original = mem::replace(&mut *runtime.config().lock(), invalid.expanded());
        let refused = Session::init(runtime.clone().into(), Vec::new(), Vec::new()).wait();
        let invalid_original = mem::replace(&mut *runtime.config().lock(), configured_original);
        let id_after = runtime.next_id();
        let continued = session
            .declare_queryable("query/capacity/runtime-survivor")
            .wait()
            .map(|queryable| queryable.undeclare().wait());
        let closed = session.close().wait();
        assert!(closed.is_ok());
        assert!(refused.is_err());
        assert_eq!(
            invalid_original
                .queries_max_retained()
                .map(NonZeroUsize::get),
            Some(oversized)
        );
        assert_eq!(
            id_after,
            id_before + 1,
            "refused init does not issue a new Session identity"
        );
        assert!(matches!(continued, Ok(Ok(()))));
    }
}

#[cfg(all(test, feature = "transport_tls", feature = "unstable"))]
mod tls_connections {
    use std::{num::NonZeroUsize, time::Duration};

    use tokio::sync::Semaphore;
    use zenoh_config::{Config, WhatAmI};

    use super::{open_tls_session, tls_configuration};

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn oversized_tls_connection_limit_refuses_startup() {
        let oversized = Semaphore::MAX_PERMITS + 1;
        let input = serde_json::json!({
            "mode": "peer",
            "listen": { "endpoints": [] },
            "connect": { "endpoints": [] },
            "scouting": {
                "multicast": { "enabled": false },
                "gossip": { "enabled": false }
            },
            "transport": { "link": { "tls": { "max_connections": oversized } } }
        });
        let config: Config = serde_json::from_value(input).unwrap();
        let opened = crate::open(config).await;
        let cause = match opened {
            Err(cause) => cause,
            Ok(session) => {
                session.close().await.unwrap();
                panic!("the oversized TLS connection limit must refuse startup");
            }
        };
        assert!(cause
            .to_string()
            .contains("Unsupported TLS connection limit"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn tls_connection_capacity_preserves_the_connected_peer() {
        for limit in [1, 2] {
            tokio::time::timeout(Duration::from_secs(10), async {
                let mut listening = tls_configuration();
                listening.set_mode(Some(WhatAmI::Router)).unwrap();
                listening
                    .listen
                    .endpoints
                    .set(vec!["tls/localhost:0".parse().unwrap()])
                    .unwrap();
                listening
                    .transport
                    .link
                    .tls
                    .set_max_connections(NonZeroUsize::new(limit))
                    .unwrap();
                let router = open_tls_session(listening).await.unwrap();
                let [locator]: [_; 1] = router.info().locators().await.try_into().unwrap();
                let address = locator.address();
                let port = address.as_str().rsplit(':').next().unwrap();
                let endpoint = format!("tls/localhost:{port}");
                let connect = || {
                    let mut config = tls_configuration();
                    config.set_mode(Some(WhatAmI::Client)).unwrap();
                    config
                        .connect
                        .endpoints
                        .set(vec![endpoint.parse().unwrap()])
                        .unwrap();
                    open_tls_session(config)
                };

                let client = connect().await.unwrap();
                let initial: Vec<_> = router.info().links().await.collect();
                let [original]: [_; 1] = initial.try_into().unwrap();
                let extra = connect().await;
                let connected: Vec<_> = router.info().links().await.collect();
                let extra = match extra {
                    Ok(extra) => Ok((extra.zid(), extra.close().await)),
                    Err(refusal) => Err(refusal),
                };
                let client_closed = client.close().await;
                let router_closed = router.close().await;

                match (limit, extra) {
                    (1, Err(_)) => assert_eq!(connected, [original]),
                    (2, Ok((added, closed))) => {
                        assert_eq!(connected.len(), 2);
                        assert!(connected.contains(&original));
                        assert_ne!(*original.zid(), added);
                        assert!(connected.iter().any(|link| *link.zid() == added));
                        closed.unwrap();
                    }
                    (limit, extra) => {
                        panic!(
                            "unexpected extra TLS connection outcome at limit {limit}: {extra:?}"
                        )
                    }
                }
                client_closed.unwrap();
                router_closed.unwrap();
            })
            .await
            .expect("the finite TLS connection capacity check completes");
        }
    }
}

#[cfg(all(test, feature = "transport_tls"))]
mod test_tls {
    use std::sync::{Arc, OnceLock};

    use rcgen::{CertificateParams, IsCa, KeyPair, PKCS_ED25519};
    use rustls::{
        client::{
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            Resumption,
        },
        crypto::{aws_lc_rs, verify_tls13_signature_with_raw_key, CryptoProvider},
        pki_types::{
            CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
            UnixTime,
        },
        server::danger::{ClientCertVerified, ClientCertVerifier},
        sign::{CertifiedKey, SingleCertAndKey},
        version::TLS13,
        ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
        SignatureScheme,
    };
    use x509_parser::prelude::{FromDer, X509Certificate};
    use zenoh_link::ProgrammaticTlsConfig;
    use zenoh_link_commons::{VerifiedLinkIdentity, VerifiedLinkScope};

    #[derive(Debug)]
    struct RawKeyTls13Verifier(Arc<CryptoProvider>);

    impl RawKeyTls13Verifier {
        fn verify_sig(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            let (_, parsed) = X509Certificate::from_der(cert)
                .map_err(|e| Error::General(format!("malformed peer certificate: {e}")))?;
            verify_tls13_signature_with_raw_key(
                message,
                &SubjectPublicKeyInfoDer::from(parsed.public_key().raw),
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    impl ServerCertVerifier for RawKeyTls13Verifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            X509Certificate::from_der(end_entity)
                .map(|_| ServerCertVerified::assertion())
                .map_err(|e| Error::General(format!("malformed server certificate: {e}")))
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("TLS 1.2 is not supported".to_owned()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.verify_sig(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.schemes()
        }
    }

    impl ClientCertVerifier for RawKeyTls13Verifier {
        fn root_hint_subjects(&self) -> &[DistinguishedName] {
            &[]
        }

        fn verify_client_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: UnixTime,
        ) -> Result<ClientCertVerified, Error> {
            X509Certificate::from_der(end_entity)
                .map(|_| ClientCertVerified::assertion())
                .map_err(|e| Error::General(format!("malformed client certificate: {e}")))
        }

        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("TLS 1.2 is not supported".to_owned()))
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            self.verify_sig(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.schemes()
        }
    }

    pub(crate) fn open_tls_config() -> ProgrammaticTlsConfig {
        static TLS: OnceLock<ProgrammaticTlsConfig> = OnceLock::new();
        TLS.get_or_init(|| {
            let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
            let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
            params.is_ca = IsCa::NoCa;
            let certificate = params.self_signed(&key).unwrap().der().clone();
            let provider = Arc::new(aws_lc_rs::default_provider());
            let signer = provider
                .key_provider
                .load_private_key(PrivateKeyDer::from(PrivatePkcs8KeyDer::from(
                    key.serialize_der(),
                )))
                .unwrap();
            let resolver = Arc::new(SingleCertAndKey::from(Arc::new(CertifiedKey::new(
                vec![certificate],
                signer,
            ))));
            let verifier = Arc::new(RawKeyTls13Verifier(Arc::clone(&provider)));

            let mut server = ServerConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&TLS13])
                .unwrap()
                .with_client_cert_verifier(verifier.clone())
                .with_cert_resolver(resolver.clone());
            server.send_tls13_tickets = 0;
            let server = Arc::new(server);

            let mut client = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_cert_resolver(resolver);
            client.resumption = Resumption::disabled();
            let client = Arc::new(client);

            ProgrammaticTlsConfig {
                server_config: Some(Arc::new(move || Arc::clone(&server))),
                client_config: Arc::new(move |_| Ok(Arc::clone(&client))),
                extract_peer_identity: Arc::new(|_, _| {
                    Ok(VerifiedLinkIdentity {
                        node_aid: "B_node".into(),
                        runtime_id: "rt-B_node".into(),
                        link_scope: VerifiedLinkScope::ClusterRouter,
                    })
                }),
            }
        })
        .clone()
    }
}

#[cfg(all(test, feature = "transport_tls"))]
pub(crate) use test_tls::open_tls_config;

#[cfg(all(test, feature = "transport_tls"))]
pub(crate) fn open_tls_session<TryIntoConfig>(config: TryIntoConfig) -> OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: TryInto<Config, Error: std::fmt::Debug> + Send + 'static,
{
    // These tests link routers with each other, which takes a router identity.
    crate::open(config).with_programmatic_tls(open_tls_config())
}

#[cfg(all(test, feature = "transport_tls"))]
pub(crate) fn tls_configuration() -> zenoh_config::Config {
    let mut config = zenoh_config::Config::default();
    config.set_mode(Some(zenoh_config::WhatAmI::Peer)).unwrap();
    config.scouting.multicast.set_enabled(Some(false)).unwrap();
    config.scouting.gossip.set_enabled(Some(false)).unwrap();
    config.listen.endpoints.set(Vec::new()).unwrap();
    config.connect.endpoints.set(Vec::new()).unwrap();
    config
        .set_queries_max_retained(std::num::NonZeroUsize::new(2))
        .unwrap();
    config
}

#[cfg(all(test, feature = "transport_tls", feature = "unstable"))]
mod unicast_receive_budget {
    use std::{num::NonZeroU32, time::Duration};

    use super::{open_tls_session, tls_configuration};

    use crate::{handlers::FifoChannel, query::ConsolidationMode, sample::Locality};

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn tls_receive_budget_refuses_unsupported_transport_mode() {
        let mut config = tls_configuration();
        config.transport.unicast.set_lowlatency(true).unwrap();
        config.transport.unicast.qos.set_enabled(false).unwrap();
        config
            .transport
            .link
            .rx
            .set_unicast_buffer_limit(NonZeroU32::new(32_768))
            .unwrap();
        let opened = open_tls_session(config).await;
        let cause = match opened {
            Err(cause) => cause,
            Ok(session) => {
                session.close().await.unwrap();
                panic!("receive budget is unsupported in low-latency mode");
            }
        };
        assert!(cause
            .to_string()
            .contains("Unsupported unicast receive buffer limit"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn tls_receive_backing_stays_charged_until_the_last_owner_releases_it() {
        let batch_bytes = 4_096;
        let mut receiving = tls_configuration();
        receiving
            .listen
            .endpoints
            .set(vec!["tls/localhost:0".parse().unwrap()])
            .unwrap();
        receiving
            .transport
            .link
            .tx
            .set_batch_size(batch_bytes)
            .unwrap();
        receiving
            .transport
            .link
            .rx
            .set_buffer_size(batch_bytes as usize)
            .unwrap();
        receiving
            .transport
            .link
            .rx
            .set_unicast_buffer_limit(NonZeroU32::new(32_768))
            .unwrap();
        let receiver = open_tls_session(receiving).await.unwrap();
        let info = receiver.info();
        let initially_charged = info.unicast_receive_bytes();
        let locators = receiver.runtime().static_runtime().unwrap().get_locators();
        let [locator] = locators.as_slice() else {
            panic!("one actual TLS listener")
        };
        let locator = locator.to_string();
        let endpoint = format!("tls/localhost:{}", locator.rsplit(':').next().unwrap());

        let key = "receive/backing";
        let queryable = receiver
            .declare_queryable(key)
            .allowed_origin(Locality::Remote)
            .with(FifoChannel::new(1))
            .await
            .unwrap();
        let mut sending = tls_configuration();
        sending
            .connect
            .endpoints
            .set(vec![endpoint.parse().unwrap()])
            .unwrap();
        sending
            .transport
            .link
            .tx
            .set_batch_size(batch_bytes)
            .unwrap();
        let sender = open_tls_session(sending).await.unwrap();
        let querier = sender
            .declare_querier(key)
            .allowed_destination(Locality::Remote)
            .consolidation(ConsolidationMode::None)
            .await
            .unwrap();
        let matching = querier
            .matching_listener()
            .with(FifoChannel::new(2))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !matching.recv_async().await.unwrap().matching() {}
        })
        .await
        .unwrap();
        let _replies = querier
            .get()
            .payload(*b"retained TLS payload")
            .await
            .unwrap();
        let query = tokio::time::timeout(Duration::from_secs(5), queryable.recv_async())
            .await
            .unwrap()
            .unwrap();
        let first = query.payload().unwrap().clone();
        let last = first.clone();
        drop(query);
        let _later_replies = querier.get().payload(*b"second TLS payload").await.unwrap();
        let later_query = tokio::time::timeout(Duration::from_secs(5), queryable.recv_async())
            .await
            .unwrap()
            .unwrap();
        let later_payload = later_query.payload().unwrap().clone();
        drop(later_query);

        receiver.close().await.unwrap();
        sender.close().await.unwrap();
        let charged_after_close = info.unicast_receive_bytes();
        drop(first);
        let charged_with_one_owner = info.unicast_receive_bytes();
        let exact_payload = last.to_bytes().into_owned();
        drop(last);
        let charged_with_later_payload = info.unicast_receive_bytes();
        let exact_later_payload = later_payload.to_bytes().into_owned();
        drop(later_payload);
        let charged_without_owners = info.unicast_receive_bytes();

        assert_eq!(initially_charged, Some(0));
        assert_eq!(charged_after_close, Some(2 * u32::from(batch_bytes)));
        assert_eq!(charged_with_one_owner, charged_after_close);
        assert_eq!(exact_payload, b"retained TLS payload");
        assert_eq!(charged_with_later_payload, Some(u32::from(batch_bytes)));
        assert_eq!(exact_later_payload, b"second TLS payload");
        assert_eq!(charged_without_owners, Some(0));
        assert_eq!(info.unicast_receive_refusals(), Some(0));
    }
}
