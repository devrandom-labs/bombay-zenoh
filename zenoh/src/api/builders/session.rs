//
// Copyright (c) 2024 ZettaScale Technology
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

#[cfg(feature = "shared-memory")]
use std::sync::Arc;
use std::{
    fmt,
    future::{Future, IntoFuture, Ready},
    pin::Pin,
    task::{ready, Context, Poll},
};

use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use zenoh_core::{Resolvable, Wait};
#[cfg(feature = "internal")]
use zenoh_keyexpr::OwnedKeyExpr;
use zenoh_result::ZResult;
use zenoh_runtime::ZRuntime;
#[cfg(feature = "shared-memory")]
use zenoh_shm::api::client_storage::ShmClientStorage;

use crate::api::session::Session;
#[cfg(feature = "internal")]
use crate::net::runtime::DynamicRuntime;
#[cfg(feature = "unstable")]
use crate::{api::timestamp_stack::GetTimestampCallback, timestamp_stack::TimestampContext};

/// A builder returned by [`crate::open`] used to open a zenoh [`Session`].
///
/// # Examples
/// ```
/// # #[tokio::main]
/// # async fn main() {
///
/// let session = zenoh::open(zenoh::Config::default()).await.unwrap();
/// # }
/// ```
#[must_use = "Resolvables do nothing unless you resolve them using `.await` or `zenoh::Wait::wait`"]
pub struct OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: std::convert::TryInto<crate::config::Config> + Send + 'static,
    <TryIntoConfig as std::convert::TryInto<crate::config::Config>>::Error: std::fmt::Debug,
{
    config: TryIntoConfig,
    #[cfg(test)]
    pub(crate) observe: Option<tokio::sync::oneshot::Sender<crate::net::runtime::WeakRuntime>>,
    #[cfg(feature = "shared-memory")]
    shm_clients: Option<Arc<ShmClientStorage>>,
    #[cfg(feature = "unstable")]
    timestamp_callback: Option<GetTimestampCallback>,
}

impl<TryIntoConfig> fmt::Debug for OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: std::convert::TryInto<crate::config::Config> + Send + 'static,
    <TryIntoConfig as std::convert::TryInto<crate::config::Config>>::Error: std::fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("OpenBuilder");
        debug.field("config", &"..");
        #[cfg(feature = "shared-memory")]
        debug.field("shm_clients", &self.shm_clients.as_ref().map(|_| ".."));
        #[cfg(feature = "unstable")]
        debug.field(
            "timestamp_callback",
            &self.timestamp_callback.as_ref().map(|_| ".."),
        );
        debug.finish()
    }
}

impl<TryIntoConfig> OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: std::convert::TryInto<crate::config::Config> + Send + 'static,
    <TryIntoConfig as std::convert::TryInto<crate::config::Config>>::Error: std::fmt::Debug,
{
    pub(crate) fn new(config: TryIntoConfig) -> Self {
        Self {
            config,
            #[cfg(test)]
            observe: None,
            #[cfg(feature = "shared-memory")]
            shm_clients: None,
            #[cfg(feature = "unstable")]
            timestamp_callback: None,
        }
    }

    /// Start opening on the SDK executor. Await the handle to receive the Session
    /// or the native error. Keep the handle to request cancellation during startup.
    /// The builder's original `.await` and `.wait()` interfaces resolve synchronously.
    ///
    /// ```no_run
    /// # async fn example(stop: impl std::future::Future<Output = ()>) -> zenoh::Result<()> {
    /// let mut opening = zenoh::open(zenoh::Config::default()).start();
    /// let session = tokio::select! {
    ///     result = &mut opening => result?,
    ///     () = stop => {
    ///         opening.cancel();
    ///         match opening.await {
    ///             Err(error) if error.is::<zenoh::session::SessionOpenCancelled>() => return Ok(()),
    ///             result => result?,
    ///         }
    ///     }
    /// };
    /// session.close().await
    /// # }
    /// ```
    pub fn start(self) -> SessionOpening {
        let cancellation = CancellationToken::new();
        let request = cancellation.clone();
        let task = ZRuntime::Application.spawn(async move { self.open(request)?.await });
        SessionOpening {
            cancellation,
            task: Some(task),
        }
    }

    fn open(self, request: CancellationToken) -> ZResult<impl Future<Output = ZResult<Session>>> {
        let config = self
            .config
            .try_into()
            .map_err(|e| zerror!("Invalid Zenoh configuration {:?}", &e))?;
        Ok(Session::open_owned(
            config,
            request,
            #[cfg(test)]
            self.observe,
            #[cfg(feature = "shared-memory")]
            self.shm_clients,
            #[cfg(feature = "unstable")]
            self.timestamp_callback,
        ))
    }
}

/// A native Session opening. Awaiting this handle joins its SDK task.
/// Dropping it requests cancellation and leaves cleanup on the SDK executor.
#[derive(Debug)]
#[must_use = "await the opening to observe its result and teardown"]
pub struct SessionOpening {
    cancellation: CancellationToken,
    task: Option<JoinHandle<ZResult<Session>>>,
}

impl SessionOpening {
    /// Request cancellation. Await this opening to observe the outcome.
    /// If cancellation wins, it returns [`SessionOpenCancelled`] after native
    /// teardown. If startup already committed its result, that result is preserved.
    /// A native operation already executing can delay completion.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }
}

impl Future for SessionOpening {
    type Output = ZResult<Session>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let task = self.task.as_mut().expect("opening polled after completion");
        let result = ready!(Pin::new(task).poll(cx));
        self.task.take();
        Poll::Ready(result?)
    }
}

impl Drop for SessionOpening {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            self.cancel();
            ZRuntime::Application.spawn(async move {
                if let Ok(Ok(session)) = task.await {
                    session.close_opening().await;
                }
            });
        }
    }
}

/// The owner cancelled startup and the SDK has finished tearing it down.
#[derive(Debug)]
pub struct SessionOpenCancelled;

impl fmt::Display for SessionOpenCancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("session opening cancelled")
    }
}

impl std::error::Error for SessionOpenCancelled {}

#[cfg(feature = "shared-memory")]
impl<TryIntoConfig> OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: std::convert::TryInto<crate::config::Config> + Send + 'static,
    <TryIntoConfig as std::convert::TryInto<crate::config::Config>>::Error: std::fmt::Debug,
{
    pub fn with_shm_clients(mut self, shm_clients: Arc<ShmClientStorage>) -> Self {
        self.shm_clients = Some(shm_clients);
        self
    }
}

#[cfg(feature = "unstable")]
impl<TryIntoConfig> OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: std::convert::TryInto<crate::config::Config> + Send + 'static,
    <TryIntoConfig as std::convert::TryInto<crate::config::Config>>::Error: std::fmt::Debug,
{
    /// Set a custom timestamp callback for timestamp stack instrumentation.
    ///
    /// The callback will be called at each interception point (Send, Route, Receive)
    /// when the timestamp stack feature is activated.
    ///
    /// If no callback is provided, the default UHLC timestamp generation will be used.
    #[zenoh_macros::unstable]
    pub fn with_timestamp_callback<F: Fn(TimestampContext) -> Vec<u8> + Send + Sync + 'static>(
        mut self,
        cb: F,
    ) -> Self {
        self.timestamp_callback = Some(Box::new(cb));
        self
    }
}

impl<TryIntoConfig> Resolvable for OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: std::convert::TryInto<crate::config::Config> + Send + 'static,
    <TryIntoConfig as std::convert::TryInto<crate::config::Config>>::Error: std::fmt::Debug,
{
    type To = ZResult<Session>;
}

impl<TryIntoConfig> Wait for OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: std::convert::TryInto<crate::config::Config> + Send + 'static,
    <TryIntoConfig as std::convert::TryInto<crate::config::Config>>::Error: std::fmt::Debug,
{
    fn wait(self) -> <Self as Resolvable>::To {
        ZRuntime::Application.block_in_place(self.open(CancellationToken::new())?)
    }
}

impl<TryIntoConfig> IntoFuture for OpenBuilder<TryIntoConfig>
where
    TryIntoConfig: std::convert::TryInto<crate::config::Config> + Send + 'static,
    <TryIntoConfig as std::convert::TryInto<crate::config::Config>>::Error: std::fmt::Debug,
{
    type Output = <Self as Resolvable>::To;
    type IntoFuture = Ready<<Self as Resolvable>::To>;

    fn into_future(self) -> Self::IntoFuture {
        std::future::ready(self.wait())
    }
}

/// Initialize a Session with an existing Runtime.
/// This operation is used by the plugins to share the same Runtime as the router.
#[zenoh_macros::internal]
pub fn init(runtime: DynamicRuntime) -> InitBuilder {
    InitBuilder {
        runtime,
        aggregated_subscribers: vec![],
        aggregated_publishers: vec![],
    }
}

/// A builder returned by [`init`] and used to initialize a Session with an existing Runtime.
#[must_use = "Resolvables do nothing unless you resolve them using `.await` or `zenoh::Wait::wait`"]
#[doc(hidden)]
#[zenoh_macros::internal]
pub struct InitBuilder {
    runtime: DynamicRuntime,
    aggregated_subscribers: Vec<OwnedKeyExpr>,
    aggregated_publishers: Vec<OwnedKeyExpr>,
}

#[zenoh_macros::internal]
impl fmt::Debug for InitBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitBuilder")
            .field("runtime", &"..")
            .field("aggregated_subscribers", &self.aggregated_subscribers)
            .field("aggregated_publishers", &self.aggregated_publishers)
            .finish()
    }
}

#[zenoh_macros::internal]
impl InitBuilder {
    #[inline]
    pub fn aggregated_subscribers(mut self, exprs: Vec<OwnedKeyExpr>) -> Self {
        self.aggregated_subscribers = exprs;
        self
    }

    #[inline]
    pub fn aggregated_publishers(mut self, exprs: Vec<OwnedKeyExpr>) -> Self {
        self.aggregated_publishers = exprs;
        self
    }
}

#[zenoh_macros::internal]
impl Resolvable for InitBuilder {
    type To = ZResult<Session>;
}

#[zenoh_macros::internal]
impl Wait for InitBuilder {
    fn wait(self) -> <Self as Resolvable>::To {
        Session::init(
            self.runtime.into(),
            self.aggregated_subscribers,
            self.aggregated_publishers,
        )
        .wait()
    }
}

#[zenoh_macros::internal]
impl IntoFuture for InitBuilder {
    type Output = <Self as Resolvable>::To;
    type IntoFuture = Ready<<Self as Resolvable>::To>;

    fn into_future(self) -> Self::IntoFuture {
        std::future::ready(self.wait())
    }
}

#[cfg(all(test, feature = "transport_tls"))]
mod startup {
    #[cfg(unix)]
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt, process::Command};
    use std::{
        future::IntoFuture,
        io::ErrorKind,
        net::{Ipv4Addr, SocketAddr, TcpListener},
        time::Duration,
    };

    use tokio::{sync::oneshot, task::yield_now, time::timeout};
    use zenoh_config::WhatAmI;
    use zenoh_core::Wait;

    use super::{SessionOpenCancelled, SessionOpening};
    use crate::{api::session::tls_configuration, net::runtime::WeakRuntime};

    const DEADLINE: Duration = Duration::from_secs(8);

    fn listening_config() -> zenoh_config::Config {
        let mut config = tls_configuration();
        config
            .listen
            .endpoints
            .set(vec!["tls/127.0.0.1:0".parse().unwrap()])
            .unwrap();
        config
    }

    struct Pending {
        opening: SessionOpening,
        runtime: WeakRuntime,
        address: SocketAddr,
        _retry_address: TcpListener,
    }

    async fn pending() -> Pending {
        let retry_address = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut config = tls_configuration();
        config.set_mode(Some(WhatAmI::Router)).unwrap();
        config
            .listen
            .endpoints
            .set(vec![
                format!("tls/{}", retry_address.local_addr().unwrap())
                    .parse()
                    .unwrap(),
                "tls/127.0.0.1:0".parse().unwrap(),
            ])
            .unwrap();
        config.insert_json5("listen/timeout_ms", "-1").unwrap();
        config
            .insert_json5("listen/exit_on_failure", "false")
            .unwrap();
        config.insert_json5("scouting/delay", "60000").unwrap();

        let (observe, receiver) = oneshot::channel();
        let mut builder = crate::open(config);
        builder.observe = Some(observe);
        let opening = builder.start();
        let runtime = timeout(DEADLINE, receiver).await.unwrap().unwrap();
        let address = timeout(DEADLINE, async {
            loop {
                let owner = runtime.upgrade().expect("runtime still opening");
                // Observe the native listener while background startup is still
                // running. The runtime advertises its locator separately.
                if let Some(locator) = owner.manager().get_locators_unicast().await.first() {
                    break locator.address().as_str().parse::<SocketAddr>().unwrap();
                }
                yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            TcpListener::bind(address).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        assert!(!opening.task.as_ref().unwrap().is_finished());
        Pending {
            opening,
            runtime,
            address,
            _retry_address: retry_address,
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancel_joins_bound_listener_and_retry_workers() {
        let Pending {
            opening,
            runtime,
            address,
            _retry_address,
        } = pending().await;
        opening.cancel();
        let error = timeout(DEADLINE, opening).await.unwrap().unwrap_err();
        assert!(error.is::<SessionOpenCancelled>(), "{error}");
        assert!(runtime.upgrade().is_none(), "startup retained the runtime");
        let _rebound = TcpListener::bind(address).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dropping_pending_opening_releases_the_listener() {
        let Pending {
            opening,
            runtime,
            address,
            _retry_address,
        } = pending().await;
        drop(opening);
        timeout(DEADLINE, async {
            while runtime.upgrade().is_some() {
                yield_now().await;
            }
        })
        .await
        .unwrap();
        let _rebound = TcpListener::bind(address).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn committed_success_survives_late_cancellation() {
        let mut config = listening_config();
        config
            .listen
            .endpoints
            .set(vec!["tls/localhost:0".parse().unwrap()])
            .unwrap();
        let opening = crate::open(config).start();
        timeout(DEADLINE, async {
            while !opening.task.as_ref().unwrap().is_finished() {
                yield_now().await;
            }
        })
        .await
        .unwrap();
        opening.cancel();
        let session = opening.await.unwrap();
        assert!(!session.is_closed());
        let locator = session.runtime().get_locators().into_iter().next().unwrap();
        let mut client = tls_configuration();
        client.set_mode(Some(WhatAmI::Client)).unwrap();
        let address = locator.address();
        let (_, port) = address.as_str().rsplit_once(':').unwrap();
        client
            .connect
            .endpoints
            .set(vec![format!("tls/localhost:{port}").parse().unwrap()])
            .unwrap();
        let peer = crate::open(client).start().await.unwrap();
        peer.close().await.unwrap();
        session.close().await.unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dropping_unclaimed_success_runs_close_on_sdk_executor() {
        let (observe, receiver) = oneshot::channel();
        let mut builder = crate::open(listening_config());
        builder.observe = Some(observe);
        let opening = builder.start();
        let runtime = receiver.await.unwrap();
        timeout(DEADLINE, async {
            while !opening.task.as_ref().unwrap().is_finished() {
                yield_now().await;
            }
        })
        .await
        .unwrap();
        let address = runtime.upgrade().unwrap().get_locators()[0]
            .address()
            .as_str()
            .parse::<SocketAddr>()
            .unwrap();
        assert_eq!(
            TcpListener::bind(address).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        drop(opening);
        timeout(DEADLINE, async {
            while runtime.upgrade().is_some() {
                yield_now().await;
            }
        })
        .await
        .unwrap();
        let _rebound = TcpListener::bind(address).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn dropping_a_live_session_releases_its_listener() {
        let (observe, receiver) = oneshot::channel();
        let mut builder = crate::open(listening_config());
        builder.observe = Some(observe);
        let session = builder.start().await.unwrap();
        let runtime = receiver.await.unwrap();
        let address = runtime.upgrade().unwrap().get_locators()[0]
            .address()
            .as_str()
            .parse::<SocketAddr>()
            .unwrap();
        assert_eq!(
            TcpListener::bind(address).unwrap_err().kind(),
            ErrorKind::AddrInUse
        );
        drop(session);
        timeout(DEADLINE, async {
            while runtime.upgrade().is_some() {
                yield_now().await;
            }
        })
        .await
        .unwrap();
        let _rebound = TcpListener::bind(address).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn legacy_invalid_configuration_is_returned_before_entering_executor() {
        struct Refused;
        impl TryFrom<Refused> for crate::Config {
            type Error = &'static str;
            fn try_from(_: Refused) -> Result<Self, Self::Error> {
                Err("invalid sample configuration")
            }
        }
        for result in [
            crate::open(Refused).wait(),
            crate::open(Refused).into_future().await,
            crate::open(Refused).start().await,
        ] {
            let error = result.unwrap_err();
            assert!(
                error.to_string().contains("invalid sample configuration"),
                "{error}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn cancellation_joins_credential_reader_after_native_timeout() {
        let fifo = std::env::temp_dir().join(format!(
            "zenoh-credential-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(made.success());
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut config = tls_configuration();
        config.set_mode(Some(WhatAmI::Client)).unwrap();
        config
            .connect
            .endpoints
            .set(vec![format!("tls/{}", peer.local_addr().unwrap())
                .parse()
                .unwrap()])
            .unwrap();
        config
            .insert_json5("transport/unicast/open_timeout", "250")
            .unwrap();
        config
            .insert_json5("transport/link/tls/max_credential_file_bytes", "65536")
            .unwrap();
        config
            .insert_json5(
                "transport/link/tls/connect_private_key",
                &serde_json::to_string(&fifo).unwrap(),
            )
            .unwrap();
        let mut opening = crate::open(config).start();
        let writer = timeout(DEADLINE, async {
            loop {
                match OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&fifo)
                {
                    Ok(writer) => break writer,
                    Err(error) if error.raw_os_error() == Some(libc::ENXIO) => yield_now().await,
                    Err(error) => panic!("opening credential fixture: {error}"),
                }
            }
        })
        .await;
        std::fs::remove_file(&fifo).unwrap();
        let writer = writer.unwrap();
        opening.cancel();
        let waiting = timeout(Duration::from_millis(500), &mut opening).await;
        drop(writer);
        assert!(
            waiting.is_err(),
            "startup completed with an outstanding credential read"
        );
        let error = timeout(DEADLINE, opening).await.unwrap().unwrap_err();
        assert!(error.is::<SessionOpenCancelled>(), "{error}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelling_listener_retry_skips_the_next_peer() {
        let busy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let peer = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut config = tls_configuration();
        config.set_mode(Some(WhatAmI::Router)).unwrap();
        config
            .listen
            .endpoints
            .set(vec![
                "tls/127.0.0.1:0".parse().unwrap(),
                format!("tls/{}", busy.local_addr().unwrap())
                    .parse()
                    .unwrap(),
            ])
            .unwrap();
        config
            .connect
            .endpoints
            .set(vec![format!("tls/{}", peer.local_addr().unwrap())
                .parse()
                .unwrap()])
            .unwrap();
        config.insert_json5("listen/timeout_ms", "-1").unwrap();
        config
            .insert_json5("listen/exit_on_failure", "true")
            .unwrap();
        config.insert_json5("connect/timeout_ms", "0").unwrap();
        config
            .insert_json5("transport/unicast/open_timeout", "250")
            .unwrap();
        let (observe, receiver) = oneshot::channel();
        let mut builder = crate::open(config);
        builder.observe = Some(observe);
        let opening = builder.start();
        let runtime = timeout(DEADLINE, receiver).await.unwrap().unwrap();
        timeout(DEADLINE, async {
            while runtime
                .upgrade()
                .unwrap()
                .manager()
                .get_listeners()
                .await
                .is_empty()
            {
                yield_now().await;
            }
        })
        .await
        .unwrap();
        opening.cancel();
        let error = timeout(DEADLINE, opening).await.unwrap().unwrap_err();
        assert!(error.is::<SessionOpenCancelled>(), "{error}");
        assert!(timeout(Duration::from_millis(50), peer.accept())
            .await
            .is_err());
    }

    #[test]
    fn synchronous_wait_and_native_refusal_keep_their_results() {
        let ready: std::future::Ready<zenoh_result::ZResult<crate::Session>> =
            crate::open(tls_configuration()).into_future();
        let legacy = zenoh_runtime::ZRuntime::Application
            .block_in_place(ready)
            .unwrap();
        legacy.close().wait().unwrap();
        let session = crate::open(tls_configuration()).wait().unwrap();
        assert!(!session.is_closed());
        session.close().wait().unwrap();
        let busy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let mut config = tls_configuration();
        config
            .listen
            .endpoints
            .set(vec![
                format!("tls/{first}").parse().unwrap(),
                format!("tls/{}", busy.local_addr().unwrap())
                    .parse()
                    .unwrap(),
            ])
            .unwrap();
        config.insert_json5("listen/timeout_ms", "0").unwrap();
        config
            .insert_json5("listen/exit_on_failure", "true")
            .unwrap();
        let error = crate::open(config).wait().unwrap_err();
        assert!(!error.is::<SessionOpenCancelled>());
        let _rebound = TcpListener::bind(first).unwrap();
        assert!(
            error
                .to_string()
                .contains("Can not create a new TLS listener"),
            "{error}"
        );
    }
}
