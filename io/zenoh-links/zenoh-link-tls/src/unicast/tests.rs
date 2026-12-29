use super::{accept_task, LinkManagerUnicastTls, LinkUnicastTls, ListenerTls};
use std::{
    fmt::Debug,
    future::{poll_fn, ready, Future},
    io::{Cursor, Error, ErrorKind},
    pin::{pin, Pin},
    slice,
    sync::{Arc, Mutex},
    task::Poll,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{lookup_host, TcpListener, TcpStream},
    runtime::Builder,
    sync::{oneshot, Semaphore},
    task::spawn_blocking,
    time::timeout,
};
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConnection, NamedGroup, ProtocolVersion},
    TlsAcceptor, TlsConnector, TlsStream,
};
use tokio_util::sync::CancellationToken;
use tracing::{
    dispatcher::{self, Dispatch},
    field::Field,
    span::{Attributes, Id, Record},
    Event, Level, Metadata, Subscriber,
};
use zenoh_link_commons::{
    LinkAuthId, LinkManagerUnicastTrait, LinkUnicastTrait, ListenersUnicastIP, NewLinkChannelSender,
};
use zenoh_protocol::core::EndPoint;
use zenoh_result::ZResult;
use zenoh_runtime::ZRuntime;
use zenoh_test_tls::{cluster_member, open_tls, read_identity, Carrier, Trust};

// Explicit finite test guard; no native/production IO default.
const TLS_IO_WAIT: Duration = Duration::from_secs(5);

const NODE: &str = "B_node";

fn tls_endpoint(address: &str) -> ZResult<EndPoint> {
    EndPoint::new("tls", address, "", "")
}

fn tls_manager(publication: NewLinkChannelSender) -> LinkManagerUnicastTls {
    LinkManagerUnicastTls::new(publication).with_programmatic_tls(open_tls(NODE))
}

fn listener_tls(carrier: &Carrier) -> ListenerTls {
    let tls = carrier.programmatic_tls(Trust::AnyCarrier);
    ListenerTls {
        server_config: tls.server_config.expect("the test carrier listens"),
        extract_peer_identity: tls.extract_peer_identity,
        handshake_timeout: HANDSHAKE_WAIT,
        close_link_on_expiration: false,
    }
}

async fn connected_tls_links() -> ZResult<(LinkUnicastTls, LinkUnicastTls)> {
    let carrier = Carrier::new(&cluster_member(NODE));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let (outgoing, incoming) = tokio::join!(TcpStream::connect(address), listener.accept());
    let outgoing = outgoing?;
    let (incoming, _) = incoming?;
    let client_source = outgoing.local_addr()?;
    let client_target = outgoing.peer_addr()?;
    let server_source = incoming.local_addr()?;
    let server_target = incoming.peer_addr()?;
    let connector = TlsConnector::from(carrier.client_config(Trust::AnyCarrier));
    let acceptor = TlsAcceptor::from(carrier.server_config(Trust::AnyCarrier));
    let (connected, accepted) = tokio::join!(
        connector.connect(ServerName::try_from("localhost")?, outgoing),
        acceptor.accept(incoming)
    );
    let connected = connected?;
    let accepted = accepted?;
    Ok((
        LinkUnicastTls::new(
            TlsStream::Client(connected),
            client_source,
            client_target,
            LinkAuthId::KeriTls(cluster_member(NODE)),
            None,
            None,
        ),
        LinkUnicastTls::new(
            TlsStream::Server(accepted),
            server_source,
            server_target,
            LinkAuthId::KeriTls(cluster_member(NODE)),
            None,
            None,
        ),
    ))
}

#[test]
fn registered_tls_listener_closes_with_the_blocking_slot_held() {
    let host = Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    host.block_on(async {
        let (publication, _incoming) = flume::bounded(1);
        let listener = tls_manager(publication);
        let first = timeout(
            TLS_IO_WAIT,
            listener.new_listener(tls_endpoint("localhost:0").unwrap()),
        )
        .await
        .expect("the first listener starts before the control")
        .unwrap();
        let sibling = timeout(
            TLS_IO_WAIT,
            listener.new_listener(tls_endpoint("localhost:0").unwrap()),
        )
        .await
        .expect("the sibling listener starts before the control")
        .unwrap();
        let registered = listener.get_listeners().await;
        let first_endpoint = registered
            .iter()
            .find(|endpoint| endpoint.address() == first.address())
            .expect("the first reported listener is registered");
        let sibling_endpoint = registered
            .iter()
            .find(|endpoint| endpoint.address() == sibling.address())
            .expect("the sibling reported listener is registered");
        let first_socket = timeout(TLS_IO_WAIT, lookup_host(first.address().as_str()))
            .await
            .expect("the first socket resolves before the control")
            .unwrap()
            .next()
            .unwrap();
        let sibling_socket = timeout(TLS_IO_WAIT, lookup_host(sibling.address().as_str()))
            .await
            .expect("the sibling socket resolves before the control")
            .unwrap()
            .next()
            .unwrap();
        assert_ne!(first_socket, sibling_socket);
        let first_bound = TcpListener::bind(first_socket).await;
        assert!(matches!(first_bound, Err(cause) if cause.kind() == ErrorKind::AddrInUse));

        let (release, released) = oneshot::channel();
        let (entered, occupied) = oneshot::channel();
        let occupant = spawn_blocking(move || {
            entered.send(()).expect("the test awaits slot occupation");
            released.blocking_recv()
        });
        timeout(TLS_IO_WAIT, occupied)
            .await
            .expect("the blocking control starts before listener retirement")
            .expect("the host blocking slot is occupied");
        let first_close = timeout(TLS_IO_WAIT, listener.del_listener(first_endpoint)).await;
        let remaining = listener.get_listeners().await;
        let released_socket = TcpListener::bind(first_socket).await;
        let occupied_socket = TcpListener::bind(sibling_socket).await;
        release
            .send(())
            .expect("the blocking slot stays held through both bind observations");
        occupant
            .await
            .expect("the blocking control joins")
            .expect("release reaches the control");
        for endpoint in &remaining {
            let alias = if endpoint == sibling_endpoint {
                tls_endpoint(&sibling_socket.to_string()).unwrap()
            } else {
                endpoint.clone()
            };
            let cleanup = timeout(TLS_IO_WAIT, listener.del_listener(&alias)).await;
            cleanup
                .expect("cleanup completes after releasing the blocking slot")
                .unwrap();
        }

        first_close
            .expect("the registered TLS listener closes without waiting for hostname lookup")
            .expect("the original accept loop is joined");
        assert_eq!(remaining.as_slice(), slice::from_ref(sibling_endpoint));
        assert!(released_socket.is_ok(), "the original socket is released");
        assert!(matches!(occupied_socket, Err(cause) if cause.kind() == ErrorKind::AddrInUse));
    });
}

#[test]
fn ambiguous_listener_lookup_defers_and_unique_lookup_returns_the_close_error() {
    ZRuntime::Application.block_on(async {
        timeout(TLS_IO_WAIT, async {
            let listeners = ListenersUnicastIP::new();
            let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let sibling = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let first_address = first.local_addr().unwrap();
            let sibling_address = sibling.local_addr().unwrap();
            let endpoint = tls_endpoint(&format!("localhost:{}", first_address.port())).unwrap();
            let alias = tls_endpoint(&first_address.to_string()).unwrap();
            let first_token = listeners.token.child_token();
            let first_close = first_token.clone();
            let sibling_token = listeners.token.child_token();
            let sibling_close = sibling_token.clone();

            listeners
                .add_listener(
                    endpoint.clone(),
                    first_address,
                    async move {
                        first_close.cancelled().await;
                        drop(first);
                        Err(Error::new(ErrorKind::Interrupted, "original listener close").into())
                    },
                    first_token,
                )
                .await
                .unwrap();
            listeners
                .add_listener(
                    endpoint.clone(),
                    sibling_address,
                    async move {
                        sibling_close.cancelled().await;
                        drop(sibling);
                        Ok(())
                    },
                    sibling_token,
                )
                .await
                .unwrap();

            let unmatched = listeners.del_registered_listener(&alias).await;
            let ambiguous = listeners.del_registered_listener(&endpoint).await;
            let registered = listeners.get_endpoints();
            let sibling_result = listeners.del_listener(sibling_address).await;
            let first_result = listeners.del_registered_listener(&endpoint).await;

            assert!(unmatched.is_none() && ambiguous.is_none());
            assert_eq!(registered, [endpoint.clone(), endpoint]);
            sibling_result.unwrap();
            let original = first_result.unwrap().unwrap_err();
            let original = original.downcast_ref::<Error>().unwrap();
            assert_eq!(original.kind(), ErrorKind::Interrupted);
            assert_eq!(original.to_string(), "original listener close");
            assert!(listeners.get_endpoints().is_empty());
        })
        .await
        .expect("listener lookup and joins finish within the fixture guard");
    });
}

#[test]
fn tls_slots_follow_both_streams_through_close_and_final_release() {
    ZRuntime::Application.block_on(async {
        timeout(TLS_IO_WAIT, async {
            let (publication, incoming) = flume::bounded(1);
            let listening_slots = Arc::new(Semaphore::new(1));
            let calling_slots = Arc::new(Semaphore::new(1));
            let listener = LinkManagerUnicastTls::with_connection_limit(
                publication.clone(),
                Arc::clone(&listening_slots),
            )
            .with_programmatic_tls(open_tls(NODE));
            let caller = LinkManagerUnicastTls::with_connection_limit(
                publication,
                Arc::clone(&calling_slots),
            )
            .with_programmatic_tls(open_tls(NODE));
            let slots = || {
                [
                    listening_slots.available_permits(),
                    calling_slots.available_permits(),
                ]
            };
            let locator = listener
                .new_listener(tls_endpoint("localhost:0").unwrap())
                .await
                .unwrap();
            let address = locator.address();
            let port = address.as_str().rsplit(':').next().unwrap();
            let endpoint = tls_endpoint(&format!("localhost:{port}")).unwrap();
            let idle = slots();
            let outgoing = caller.new_link(endpoint.clone()).await.unwrap();
            let accepted = incoming.recv_async().await.unwrap();
            let live = slots();
            let outgoing_owner = outgoing.clone();
            let accepted_owner = accepted.clone();
            let closed = tokio::join!(outgoing.close(), accepted.close());
            drop((outgoing, accepted));
            let held = slots();
            drop((outgoing_owner, accepted_owner));
            let released = slots();
            let replacement = caller.new_link(endpoint.clone()).await.unwrap();
            let accepted = incoming.recv_async().await.unwrap();
            let replacement_slots = slots();
            let replaced = tokio::join!(replacement.close(), accepted.close());
            drop((replacement, accepted));
            let final_slots = slots();
            let listener_closed = listener.del_listener(&endpoint).await;

            closed.0.unwrap();
            closed.1.unwrap();
            replaced.0.unwrap();
            replaced.1.unwrap();
            listener_closed.unwrap();
            assert_eq!(
                [idle, live, held, released, replacement_slots, final_slots],
                [[1, 1], [0, 0], [0, 0], [1, 1], [0, 0], [1, 1]],
            );
        })
        .await
        .expect("the finite TLS connection lifetime check completes");
    });
}

#[test]
fn pending_read_preserves_write_progress_and_borrowed_wait_resumption() {
    ZRuntime::Application.block_on(async {
        let startup = timeout(TLS_IO_WAIT, connected_tls_links()).await;
        let (link, peer) = startup.expect("pair guard").expect("actual mTLS pair");
        let mut received = [0_u8; 3];
        let mut peer_received = [0_u8; 3];
        let (first, borrowed, written, flushed, peer_read, peer_written, peer_flushed, resumed) = {
            let mut reading = pin!(link.read_exact(&mut received, None));
            let mut acquired = None;
            let first = poll_fn(|cx| {
                Poll::Ready(match reading.as_mut().poll(cx) {
                    Poll::Ready(original) => {
                        acquired = Some(original);
                        Poll::Ready(())
                    }
                    Poll::Pending => Poll::Pending,
                })
            })
            .await;
            let borrowed = {
                let mut wait = pin!(poll_fn(|cx| {
                    if acquired.is_some() {
                        return Poll::Ready(());
                    }
                    match reading.as_mut().poll(cx) {
                        Poll::Ready(original) => {
                            acquired = Some(original);
                            Poll::Ready(())
                        }
                        Poll::Pending => Poll::Pending,
                    }
                }));
                poll_fn(|cx| Poll::Ready(wait.as_mut().poll(cx))).await
            }; // Only the borrowed wait is disposed; reading remains the SAME operation.
            let written = timeout(TLS_IO_WAIT, link.write_all(b"out", None)).await;
            // Native TLS writes can buffer; flush is an explicit private-owner test effect.
            let flushed = timeout(TLS_IO_WAIT, async {
                link.writer.lock().await.flush().await
            })
            .await;
            let peer_read = timeout(TLS_IO_WAIT, peer.read_exact(&mut peer_received, None)).await;
            let peer_written = timeout(TLS_IO_WAIT, peer.write_all(b"in!", None)).await;
            let peer_flushed = timeout(TLS_IO_WAIT, async {
                peer.writer.lock().await.flush().await
            })
            .await;
            let resumed = match acquired {
                Some(original) => timeout(TLS_IO_WAIT, ready(original)).await,
                None => timeout(TLS_IO_WAIT, reading).await,
            };
            (
                first,
                borrowed,
                written,
                flushed,
                peer_read,
                peer_written,
                peer_flushed,
                resumed,
            )
        };
        let link_close = timeout(TLS_IO_WAIT, LinkUnicastTrait::close(&link)).await;
        let mut peer_end = [0_u8; 1];
        let peer_eof = timeout(TLS_IO_WAIT, peer.read(&mut peer_end, None)).await;
        let peer_close = timeout(TLS_IO_WAIT, LinkUnicastTrait::close(&peer)).await;
        let mut link_end = [0_u8; 1];
        let link_eof = timeout(TLS_IO_WAIT, link.read(&mut link_end, None)).await;
        assert!(matches!(&first, Poll::Pending));
        assert!(matches!(&borrowed, Poll::Pending));
        assert!(matches!(&written, Ok(Ok(()))) && matches!(&flushed, Ok(Ok(()))));
        assert!(matches!(&peer_written, Ok(Ok(()))) && matches!(&peer_flushed, Ok(Ok(()))));
        assert!(matches!(&peer_read, Ok(Ok(()))) && matches!(&resumed, Ok(Ok(()))));
        assert_eq!(peer_received, *b"out");
        assert_eq!(received, *b"in!");
        assert!(matches!(&link_close, Ok(Ok(()))) && matches!(&peer_close, Ok(Ok(()))));
        assert!(matches!(&peer_eof, Ok(Ok(0))) && matches!(&link_eof, Ok(Ok(0))));
    });
}

#[test]
fn disposed_read_operation_releases_lane_and_abandonment_remains_native_eof_error() {
    ZRuntime::Application.block_on(async {
        let startup = timeout(TLS_IO_WAIT, connected_tls_links()).await;
        let (link, peer) = startup.expect("pair guard").expect("actual mTLS pair");
        let mut cancelled_bytes = [0_u8; 3];
        let mut cancelled_result = None;
        let pending = {
            let mut reading = pin!(link.read_exact(&mut cancelled_bytes, None));
            poll_fn(|cx| {
                Poll::Ready(match reading.as_mut().poll(cx) {
                    Poll::Ready(original) => {
                        cancelled_result = Some(original);
                        Poll::Ready(())
                    }
                    Poll::Pending => Poll::Pending,
                })
            })
            .await
        }; // The actual read operation is disposed before any application bytes are sent.
        let written = timeout(TLS_IO_WAIT, peer.write_all(b"new", None)).await;
        let flushed = timeout(TLS_IO_WAIT, async {
            peer.writer.lock().await.flush().await
        })
        .await;
        let mut received = [0_u8; 3];
        let replacement_read = timeout(TLS_IO_WAIT, link.read_exact(&mut received, None)).await;
        drop(link); // Exact entire native owner surrender; NOT graceful close_notify.
        let mut peer_end = [0_u8; 1];
        let abandoned = timeout(TLS_IO_WAIT, peer.read(&mut peer_end, None)).await;
        let peer_close = timeout(TLS_IO_WAIT, LinkUnicastTrait::close(&peer)).await;
        // Preserve the actual native cause; the cleanup attempt remains owned to scope exit.
        let native_error = abandoned
            .as_ref()
            .ok()
            .and_then(|native| native.as_ref().err())
            .and_then(|cause| {
                cause.downcast_ref::<Error>().or_else(|| {
                    cause
                        .source()
                        .and_then(|source| source.downcast_ref::<Error>())
                })
            });
        let native_kind = native_error.map(Error::kind);
        let close_error = peer_close
            .as_ref()
            .ok()
            .and_then(|native| native.as_ref().err())
            .and_then(|cause| {
                cause.downcast_ref::<Error>().or_else(|| {
                    cause
                        .source()
                        .and_then(|source| source.downcast_ref::<Error>())
                })
            });
        assert!(matches!(&pending, Poll::Pending));
        assert!(cancelled_result.is_none());
        assert_eq!(cancelled_bytes, [0_u8; 3]);
        assert!(matches!(&written, Ok(Ok(()))) && matches!(&flushed, Ok(Ok(()))));
        assert!(matches!(&replacement_read, Ok(Ok(()))));
        assert_eq!(received, *b"new");
        assert!(matches!(&abandoned, Ok(Err(_))));
        assert_eq!(native_kind, Some(ErrorKind::UnexpectedEof));
        assert!(
            peer_close.is_ok(),
            "actual peer cleanup must finish within fixture guard"
        );
        if let Ok(Err(_)) = &peer_close {
            assert!(
                close_error.is_some(),
                "abandoned-peer close keeps its actual native IO source"
            );
        }
    });
}

const HANDSHAKE_HOLD: Duration = Duration::from_secs(1);
const HANDSHAKE_WAIT: Duration = Duration::from_secs(10);
const TRACE_WAIT: Duration = Duration::from_secs(30);

enum HandshakeObservation {
    SecondPeer,
    ListenerCancellation,
}

#[test]
fn held_handshake_does_not_delay_a_second_peer() {
    observe_first_handshake(HandshakeObservation::SecondPeer);
}

#[test]
fn listener_cancellation_retires_original_pending_handshake() {
    observe_first_handshake(HandshakeObservation::ListenerCancellation);
}

#[expect(
    clippy::too_many_lines,
    reason = "one real handshake observation and complete native cleanup trace"
)]
fn observe_first_handshake(observation: HandshakeObservation) {
    let token = CancellationToken::new();
    let _listener_stop = token.clone().drop_guard();
    ZRuntime::Application.block_on(async {
        timeout(TRACE_WAIT, async {
            let carrier = Carrier::new(&cluster_member(NODE));
            let client = carrier.client_config(Trust::AnyCarrier);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let (publication, incoming) = flume::unbounded();
            let mut listening = ZRuntime::Acceptor.spawn(accept_task(
                listener,
                listener_tls(&carrier),
                token.clone(),
                publication,
                None,
            ));
            let first_started = Instant::now();
            let mut first = TcpStream::connect(address).await.unwrap();
            let mut first_tls = ClientConnection::new(
                Arc::clone(&client), ServerName::try_from("localhost").unwrap()
            ).unwrap();
            let mut hello = Vec::new();
            let hello_length = first_tls.write_tls(&mut hello);
            let hello_sent = timeout(TLS_IO_WAIT, first.write_all(&hello)).await;
            let mut flights = Vec::new();
            let mut parsed = Vec::new();
            let first_flight = timeout(TLS_IO_WAIT, async {
                while first_tls.is_handshaking() {
                    let mut header = [0_u8; 5];
                    first.read_exact(&mut header).await?;
                    let size = usize::from(u16::from_be_bytes([header[3], header[4]]));
                    let mut flight = Vec::from(header);
                    flight.resize(5 + size, 0);
                    first.read_exact(&mut flight[5..]).await?;
                    first_tls.read_tls(&mut Cursor::new(&flight))?;
                    flights.push(flight);
                    let original = first_tls.process_new_packets();
                    match original {
                        Ok(state) => parsed.push(Ok(state)),
                        Err(cause) => { parsed.push(Err(cause)); break; }
                    }
                }
                Ok::<(), Error>(())
            }).await;
            // Retain client authentication/Finished bytes locally; do not write them.
            if let HandshakeObservation::ListenerCancellation = observation {
                let mut before_cancel = [0_u8; 1];
                let first_open = first.try_read(&mut before_cancel);
                token.cancel();
                let mut stopped = None;
                let observed = timeout(HANDSHAKE_HOLD, poll_fn(|context| {
                    match Pin::new(&mut listening).poll(context) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(original) => {
                            stopped = Some(original);
                            Poll::Ready(())
                        }
                    }
                })).await;
                let mut peer_end = [0_u8; 1];
                let peer_eof = if stopped.is_some() {
                    Some(timeout(TLS_IO_WAIT, first.read(&mut peer_end)).await)
                } else {
                    None
                };
                let mut after_cancel = [0_u8; 1];
                let still_open = first.try_read(&mut after_cancel);
                let held_for = first_started.elapsed();
                let first_release = first.shutdown().await;
                drop(first);
                let resumed = if stopped.is_none() {
                    Some(timeout(TLS_IO_WAIT, &mut listening).await)
                } else {
                    None
                };
                let mut extras = Vec::new();
                let exhausted = loop {
                    match incoming.try_recv() {
                        Ok(link) => {
                            let original = timeout(TLS_IO_WAIT, link.close()).await;
                            extras.push((link, original));
                        }
                        Err(original) => break original,
                    }
                };
                hello_length.expect("the real ClientHello is encoded");
                hello_sent.expect("ClientHello write guard").expect("actual ClientHello sent");
                first_flight.expect("first server-flight guard").expect("actual first server flight");
                assert!(!flights.is_empty());
                for original in parsed { original.expect("actual server flight authenticates"); }
                assert!(!first_tls.is_handshaking());
                assert!(first_tls.wants_write(), "actual client Finished remains withheld");
                assert!(held_for < HANDSHAKE_WAIT, "native first-handshake deadline had not expired");
                assert!(matches!(&first_open, Err(cause) if cause.kind() == ErrorKind::WouldBlock));
                first_release.expect("first TCP shutdown before explicit native owner surrender");
                if let Some(original) = &resumed {
                    assert!(matches!(original, Ok(Ok(Ok(())))));
                } else {
                    assert!(matches!(&stopped, Some(Ok(Ok(())))));
                }
                assert!(extras.is_empty());
                assert!(matches!(&exhausted, flume::TryRecvError::Disconnected));
                if observed.is_ok() {
                    assert!(matches!(&peer_eof, Some(Ok(Ok(0) | Err(_)))));
                } else {
                    assert!(matches!(&still_open, Err(cause) if cause.kind() == ErrorKind::WouldBlock));
                }
                assert!(observed.is_ok(), "listener remained joined-pending while its held peer was unreleased");
                return;
            }
            let outgoing = TcpStream::connect(address).await.unwrap();
            let second_address = outgoing.local_addr().unwrap();
            let connector = TlsConnector::from(client);
            let mut second = pin!(connector.connect(ServerName::try_from("localhost").unwrap(), outgoing));
            let mut acquired = None;
            let held = timeout(HANDSHAKE_HOLD, poll_fn(|context| {
                match second.as_mut().poll(context) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(original) => {
                        acquired = Some(original);
                        Poll::Ready(())
                    }
                }
            })).await;
            let mut accepted = None;
            if acquired.as_ref().is_some_and(Result::is_ok) {
                accepted = Some(timeout(TLS_IO_WAIT, incoming.recv_async()).await);
            }
            let before_release = accepted.as_ref().and_then(|native| {
                native.as_ref().ok().and_then(|native| native.as_ref().ok())
                    .map(|link| link.get_dst().address().to_string())
            });
            let held_for = first_started.elapsed();
            let mut first_unread = [0_u8; 1];
            let first_open = first.try_read(&mut first_unread);
            let first_release = first.shutdown().await;
            drop(first); // Deliberate abandonment releases the held handshake, not graceful TLS close.
            let resumed = if acquired.is_none() {
                Some(timeout(TLS_IO_WAIT, poll_fn(|context| {
                    match second.as_mut().poll(context) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(original) => {
                            acquired = Some(original);
                            Poll::Ready(())
                        }
                    }
                })).await)
            } else { None };
            let mut written = None;
            let mut flushed = None;
            let mut read = None;
            let mut link_close = None;
            let mut peer_eof = None;
            let mut peer_close = None;
            let mut link_eof = None;
            let mut received = [0_u8; 3];
            let mut peer_end = [0_u8; 1];
            let mut link_end = [0_u8; 1];
            if let Some(Ok(peer)) = acquired.as_mut() {
                if accepted.is_none() {
                    accepted = Some(timeout(TLS_IO_WAIT, incoming.recv_async()).await);
                }
                if let Some(Ok(Ok(link))) = accepted.as_ref() {
                    written = Some(timeout(TLS_IO_WAIT, peer.write_all(b"one")).await);
                    flushed = Some(timeout(TLS_IO_WAIT, peer.flush()).await);
                    read = Some(timeout(TLS_IO_WAIT, link.read_exact(&mut received, None)).await);
                    link_close = Some(timeout(TLS_IO_WAIT, link.close()).await);
                    peer_eof = Some(timeout(TLS_IO_WAIT, peer.read(&mut peer_end)).await);
                    peer_close = Some(timeout(TLS_IO_WAIT, peer.shutdown()).await);
                    link_eof = Some(timeout(TLS_IO_WAIT, link.read(&mut link_end, None)).await);
                } else {
                    peer_close = Some(timeout(TLS_IO_WAIT, peer.shutdown()).await);
                }
            }
            token.cancel();
            let stopped = timeout(TLS_IO_WAIT, &mut listening).await;
            let aborted = if stopped.is_err() {
                listening.abort();
                Some(timeout(TLS_IO_WAIT, &mut listening).await)
            } else { None };
            let mut extras = Vec::new();
            let exhausted = loop {
                match incoming.try_recv() {
                    Ok(link) => {
                        let original = timeout(TLS_IO_WAIT, link.close()).await;
                        extras.push((link, original));
                    }
                    Err(original) => break original,
                }
            };
            hello_length.expect("the real ClientHello is encoded");
            hello_sent.expect("ClientHello write guard").expect("actual ClientHello sent");
            first_flight.expect("first server-flight guard").expect("actual first server flight");
            assert!(!flights.is_empty());
            for original in parsed { original.expect("actual server flight authenticates"); }
            assert!(!first_tls.is_handshaking());
            assert!(first_tls.wants_write(), "actual client completion bytes remain withheld");
            assert!(held_for < HANDSHAKE_WAIT, "first handshake native deadline had not expired");
            assert!(matches!(&first_open, Err(cause) if cause.kind() == ErrorKind::WouldBlock),
                "the first raw peer remains open without new server bytes before release");
            first_release.expect("explicit first TCP abandonment");
            if let Some(original) = resumed { original.expect("same second operation resumes"); }
            acquired.expect("actual second completion").expect("valid second mTLS connection");
            let link = accepted.expect("actual native handoff").expect("native handoff guard")
                .expect("original accepted second link");
            assert_eq!(link.get_dst().address().to_string(), second_address.to_string());
            assert!(matches!(&written, Some(Ok(Ok(())))));
            assert!(matches!(&flushed, Some(Ok(Ok(())))));
            assert!(matches!(&read, Some(Ok(Ok(())))));
            assert_eq!(received, *b"one");
            assert!(matches!(&link_close, Some(Ok(Ok(())))));
            assert!(matches!(&peer_eof, Some(Ok(Ok(0)))));
            assert!(matches!(&peer_close, Some(Ok(Ok(())))));
            assert!(matches!(&link_eof, Some(Ok(Ok(0)))));
            assert!(matches!(&stopped, Ok(Ok(Ok(())))));
            assert!(aborted.is_none());
            assert!(extras.is_empty());
            assert!(matches!(&exhausted, flume::TryRecvError::Disconnected));
            assert!(held.is_ok(), "the second mTLS operation waited for the held first handshake");
            assert_eq!(before_release.as_deref(), Some(second_address.to_string().as_str()),
                "the second link reached the actual native receiver before the first was released");
        }).await
    }).expect("complete handshake trace timed out; setup/cleanup failure, not comparison evidence");
}

#[derive(Default)]
struct AcceptedTls {
    messages: Mutex<Vec<String>>,
}

impl Subscriber for AcceptedTls {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event()
            && metadata.target() == "zenoh_link_tls::unicast"
            && metadata.level() == &Level::DEBUG
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        unreachable!("the accepted-peer observer enables no spans")
    }

    fn record(&self, _: &Id, _: &Record<'_>) {
        unreachable!("the accepted-peer observer creates no span identities")
    }

    fn record_follows_from(&self, _: &Id, _: &Id) {
        unreachable!("the accepted-peer observer creates no span identities")
    }

    fn event(&self, event: &Event<'_>) {
        let mut messages = self.messages.lock().expect("accepted-peer observations");
        event.record(&mut |field: &Field, value: &dyn Debug| {
            if field.name() == "message" {
                messages.push(format!("{value:?}"));
            }
        });
    }

    fn enter(&self, _: &Id) {
        unreachable!("the accepted-peer observer creates no span identities")
    }

    fn exit(&self, _: &Id) {
        unreachable!("the accepted-peer observer creates no span identities")
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one native handoff and complete cleanup trace"
)]
fn listener_stop_retires_full_handoff_and_preserves_queued_original() {
    ZRuntime::Application
        .block_on(async {
            timeout(TRACE_WAIT, async {
                let carrier = Carrier::new(&cluster_member(NODE));
                let connector = TlsConnector::from(carrier.client_config(Trust::AnyCarrier));
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let token = CancellationToken::new();
                let _listener_stop = token.clone().drop_guard();
                let (publication, incoming) = flume::bounded(1);
                let accepted = Arc::new(AcceptedTls::default());
                let diagnostics = Dispatch::new(Arc::clone(&accepted));
                // While only one dispatcher exists, tracing asks the current thread's default
                // whether a callsite is enabled and caches the answer process-wide. Another
                // test reaching the accept event first would then disable it here too.
                let _second_dispatcher = Dispatch::new(Arc::clone(&accepted));
                let mut listening = Box::pin(accept_task(
                    listener,
                    listener_tls(&carrier),
                    token.clone(),
                    publication,
                    None,
                ));
                let mut listener_result = None;
                let mut first_client = None;
                let first_socket = TcpStream::connect(address).await.unwrap();
                let first_address = first_socket.local_addr().unwrap();
                let first_progress = {
                    let mut connecting = pin!(connector
                        .connect(ServerName::try_from("localhost").unwrap(), first_socket,));
                    timeout(
                        TLS_IO_WAIT,
                        poll_fn(|context| {
                            if first_client.is_none() {
                                if let Poll::Ready(original) = connecting.as_mut().poll(context) {
                                    first_client = Some(original);
                                }
                            }
                            if listener_result.is_none() {
                                if let Poll::Ready(original) =
                                    dispatcher::with_default(&diagnostics, || {
                                        listening.as_mut().poll(context)
                                    })
                                {
                                    listener_result = Some(original);
                                }
                            }
                            if first_client.as_ref().is_some_and(Result::is_ok)
                                && incoming.len() == 1
                            {
                                Poll::Ready(())
                            } else {
                                Poll::Pending
                            }
                        }),
                    )
                    .await
                };
                let second_socket = TcpStream::connect(address).await.unwrap();
                let second_address = second_socket.local_addr().unwrap();
                let second_event = format!(
                    "Accepted TLS connection on {address:?}: {second_address:?}. {:?}.",
                    cluster_member(NODE),
                );
                let mut second_client = None;
                let mut handoff_pending = None;
                let mut full_at_handoff = None;
                let second_progress = {
                    let mut connecting = pin!(connector
                        .connect(ServerName::try_from("localhost").unwrap(), second_socket,));
                    timeout(
                        TLS_IO_WAIT,
                        poll_fn(|context| {
                            if second_client.is_none() {
                                if let Poll::Ready(original) = connecting.as_mut().poll(context) {
                                    second_client = Some(original);
                                }
                            }
                            if listener_result.is_some() {
                                return Poll::Ready(());
                            }
                            let original = dispatcher::with_default(&diagnostics, || {
                                listening.as_mut().poll(context)
                            });
                            match original {
                                Poll::Ready(original) => {
                                    listener_result = Some(original);
                                    Poll::Ready(())
                                }
                                Poll::Pending => {
                                    let messages = accepted.messages.lock().unwrap();
                                    if messages.iter().any(|message| message == &second_event)
                                        && second_client.as_ref().is_some_and(Result::is_ok)
                                    {
                                        handoff_pending = Some(Poll::<()>::Pending);
                                        full_at_handoff = Some(incoming.len());
                                        Poll::Ready(())
                                    } else {
                                        Poll::Pending
                                    }
                                }
                            }
                        }),
                    )
                    .await
                };
                let observations = accepted.messages.lock().unwrap().clone();
                // No other executor has polled this SAME future before cancellation.
                token.cancel();
                let post_cancel = Arc::new(Mutex::new(Vec::new()));
                let recorded_polls = Arc::clone(&post_cancel);
                let mut joining = if listener_result.is_none() {
                    Some(ZRuntime::Acceptor.spawn(poll_fn(move |context| {
                        match listening.as_mut().poll(context) {
                            Poll::Pending => {
                                recorded_polls.lock().unwrap().push(Poll::Pending);
                                Poll::Pending
                            }
                            Poll::Ready(original) => {
                                recorded_polls.lock().unwrap().push(Poll::Ready(()));
                                Poll::Ready(original)
                            }
                        }
                    })))
                } else {
                    None
                };
                let mut stopped = None;
                let early_join = if let Some(joining) = joining.as_mut() {
                    Some(
                        timeout(
                            HANDSHAKE_HOLD,
                            poll_fn(|context| match Pin::new(&mut *joining).poll(context) {
                                Poll::Pending => Poll::Pending,
                                Poll::Ready(original) => {
                                    stopped = Some(original);
                                    Poll::Ready(())
                                }
                            }),
                        )
                        .await,
                    )
                } else {
                    None
                };
                // Even a failed early observation must release originals and join.
                let first = incoming.try_recv();
                let resumed = if stopped.is_none() {
                    if let Some(joining) = joining.as_mut() {
                        Some(
                            timeout(
                                TLS_IO_WAIT,
                                poll_fn(|context| match Pin::new(&mut *joining).poll(context) {
                                    Poll::Pending => Poll::Pending,
                                    Poll::Ready(original) => {
                                        stopped = Some(original);
                                        Poll::Ready(())
                                    }
                                }),
                            )
                            .await,
                        )
                    } else {
                        None
                    }
                } else {
                    None
                };
                let second = incoming.try_recv();
                let mut extras = Vec::new();
                let exhausted = loop {
                    match incoming.try_recv() {
                        Ok(link) => {
                            let original = timeout(TLS_IO_WAIT, link.close()).await;
                            extras.push((link, original));
                        }
                        Err(original) => break original,
                    }
                };
                let first_description = first.as_ref().ok().map(|link| {
                    (
                        link.get_src().to_string(),
                        link.get_dst().to_string(),
                        link.get_auth_id().clone(),
                    )
                });
                let second_description = second.as_ref().ok().map(|link| {
                    (
                        link.get_src().to_string(),
                        link.get_dst().to_string(),
                        link.get_auth_id().clone(),
                    )
                });
                let first_auth = first_client
                    .as_ref()
                    .and_then(|original| original.as_ref().ok())
                    .map(|peer| read_identity(&peer.get_ref().1.peer_certificates().unwrap()[0]));
                let second_auth = second_client
                    .as_ref()
                    .and_then(|original| original.as_ref().ok())
                    .map(|peer| read_identity(&peer.get_ref().1.peer_certificates().unwrap()[0]));
                let mut written = None;
                let mut flushed = None;
                if let Some(Ok(peer)) = first_client.as_mut() {
                    written = Some(timeout(TLS_IO_WAIT, peer.write_all(b"kept")).await);
                    flushed = Some(timeout(TLS_IO_WAIT, peer.flush()).await);
                }
                let mut bytes = [0_u8; 4];
                let mut read = None;
                let mut return_written = None;
                let mut return_read = None;
                let mut returned = [0_u8; 4];
                if let Ok(link) = &first {
                    read = Some(timeout(TLS_IO_WAIT, link.read_exact(&mut bytes, None)).await);
                    return_written =
                        Some(timeout(TLS_IO_WAIT, link.write_all(b"back", None)).await);
                }
                if let Some(Ok(peer)) = first_client.as_mut() {
                    return_read = Some(timeout(TLS_IO_WAIT, peer.read_exact(&mut returned)).await);
                }
                let mut first_link_close = None;
                if let Ok(link) = &first {
                    first_link_close = Some(timeout(TLS_IO_WAIT, link.close()).await);
                }
                let mut second_link_close = None;
                if let Ok(link) = &second {
                    second_link_close = Some(timeout(TLS_IO_WAIT, link.close()).await);
                }
                let mut first_peer_eof = None;
                let mut first_peer_close = None;
                let mut second_peer_eof = None;
                let mut second_peer_close = None;
                let mut end = [0_u8; 1];
                if let Some(Ok(peer)) = first_client.as_mut() {
                    first_peer_eof = Some(timeout(TLS_IO_WAIT, peer.read(&mut end)).await);
                    first_peer_close = Some(timeout(TLS_IO_WAIT, peer.shutdown()).await);
                }
                if let Some(Ok(peer)) = second_client.as_mut() {
                    second_peer_eof = Some(timeout(TLS_IO_WAIT, peer.read(&mut end)).await);
                    second_peer_close = Some(timeout(TLS_IO_WAIT, peer.shutdown()).await);
                }
                let mut first_link_eof = None;
                let mut second_link_eof = None;
                if let Ok(link) = &first {
                    first_link_eof = Some(timeout(TLS_IO_WAIT, link.read(&mut end, None)).await);
                }
                if let Ok(link) = &second {
                    second_link_eof = Some(timeout(TLS_IO_WAIT, link.read(&mut end, None)).await);
                }
                let resident_after = incoming.len();
                let after_cancel = post_cancel.lock().unwrap().clone();
                drop(first);
                let second_refusal = match second {
                    Ok(link) => {
                        drop(link);
                        None
                    }
                    Err(original) => Some(original),
                };
                let extra_results = extras
                    .into_iter()
                    .map(|(link, original)| {
                        drop(link);
                        original
                    })
                    .collect::<Vec<_>>();
                drop(first_client);
                drop(second_client);
                drop(incoming);
                first_progress.expect("first actual mTLS handoff guard");
                second_progress.expect("second actual mTLS handoff guard");
                assert!(
                    listener_result.is_none(),
                    "no premature listener completion"
                );
                assert!(matches!(&handoff_pending, Some(Poll::Pending)));
                assert_eq!(full_at_handoff, Some(1));
                assert!(observations.iter().any(|message| message == &second_event));
                assert!(matches!(&stopped, Some(Ok(Ok(())))));
                assert!(matches!(after_cancel.last(), Some(Poll::Ready(()))));
                if let Some(original) = resumed {
                    original.expect("same listener actual join guard");
                }
                assert_eq!(resident_after, 0);
                let first_description = first_description.expect("exact first queued original");
                assert_eq!(
                    first_description,
                    (
                        format!("tls/{address}"),
                        format!("tls/{first_address}"),
                        LinkAuthId::KeriTls(cluster_member(NODE)),
                    )
                );
                let first_auth = first_auth
                    .expect("first client native authentication")
                    .unwrap();
                let second_auth = second_auth
                    .expect("second client native authentication")
                    .unwrap();
                assert_eq!(first_auth, cluster_member(NODE));
                assert_eq!(second_auth, cluster_member(NODE));
                assert!(matches!(&written, Some(Ok(Ok(())))));
                assert!(matches!(&flushed, Some(Ok(Ok(())))));
                assert!(matches!(&read, Some(Ok(Ok(())))));
                assert_eq!(bytes, *b"kept");
                assert!(matches!(&return_written, Some(Ok(Ok(())))));
                assert!(matches!(&return_read, Some(Ok(Ok(_)))));
                assert_eq!(returned, *b"back");
                assert!(matches!(&first_link_close, Some(Ok(Ok(())))));
                assert!(matches!(&first_peer_eof, Some(Ok(Ok(0)))));
                assert!(matches!(&first_peer_close, Some(Ok(Ok(())))));
                assert!(matches!(&first_link_eof, Some(Ok(Ok(0)))));
                assert!(matches!(&second_peer_eof, Some(Ok(Ok(0)))));
                assert!(matches!(&second_peer_close, Some(Ok(Ok(())))));
                match second_description {
                    Some(original) => {
                        assert_eq!(
                            original,
                            (
                                format!("tls/{address}"),
                                format!("tls/{second_address}"),
                                LinkAuthId::KeriTls(cluster_member(NODE)),
                            )
                        );
                        assert!(matches!(&second_link_close, Some(Ok(Ok(())))));
                        assert!(matches!(&second_link_eof, Some(Ok(Ok(0)))));
                        assert!(matches!(&early_join, Some(Err(_))));
                        assert!(
                            matches!(after_cancel.first(), Some(Poll::Pending)),
                            "a real post-cancel native poll, not scheduling delay, must block"
                        );
                    }
                    None => {
                        assert!(matches!(
                            &second_refusal,
                            Some(flume::TryRecvError::Disconnected)
                        ));
                        assert!(second_link_close.is_none());
                    }
                }
                assert!(matches!(&exhausted, flume::TryRecvError::Disconnected));
                assert!(extra_results.is_empty());
                assert!(
                    matches!(&early_join, Some(Ok(()))),
                    "listener stop remained pending behind the full original handoff"
                );
            })
            .await
        })
        .expect("whole handoff guard is setup/cleanup failure, not law evidence");
}

#[test]
fn cancelled_hostname_lookup_keeps_its_connection_slot_until_joined() {
    let host = Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    host.block_on(async {
        let (publication, _incoming) = flume::bounded(1);
        let slots = Arc::new(Semaphore::new(1));
        let tasks = tokio_util::task::TaskTracker::new();
        tasks.close();
        let manager = LinkManagerUnicastTls::with_connection_limit(publication, slots.clone())
            .with_blocking_tasks(tasks.clone())
            .with_programmatic_tls(open_tls(NODE));
        let (release, released) = oneshot::channel();
        let (entered, occupied) = oneshot::channel();
        let occupant = spawn_blocking(move || {
            entered.send(()).unwrap();
            released.blocking_recv()
        });
        timeout(TLS_IO_WAIT, occupied).await.unwrap().unwrap();
        let mut opening = Box::pin(manager.new_link(tls_endpoint("localhost:0").unwrap()));
        tokio::select! {
            biased;
            _ = &mut opening => panic!("hostname resolution must wait for the blocking worker"),
            _ = ready(()) => {}
        }
        assert_eq!(slots.available_permits(), 0);
        drop(opening);
        let retained = slots.available_permits() == 0;
        let outstanding = !tasks.is_empty();
        release.send(()).unwrap();
        occupant.await.unwrap().unwrap();
        timeout(TLS_IO_WAIT, tasks.wait()).await.unwrap();
        assert!(
            retained,
            "cancelled hostname resolution released its connection slot early"
        );
        assert!(
            outstanding,
            "session close missed the queued hostname lookup"
        );
        assert_eq!(slots.available_permits(), 1);
    });
}

async fn raw_acceptor(carrier: &Carrier) -> (TcpListener, TlsAcceptor) {
    (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TlsAcceptor::from(carrier.server_config(Trust::AnyCarrier)),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_and_dialer_negotiate_tls13_with_the_hybrid_group() {
    let carrier = Carrier::new(&cluster_member(NODE));
    let (publication, _incoming) = flume::bounded(1);
    let manager = tls_manager(publication);

    let locator = manager
        .new_listener(tls_endpoint("127.0.0.1:0").unwrap())
        .await
        .unwrap();
    let raw = TcpStream::connect(locator.address().as_str())
        .await
        .unwrap();
    let dialer = TlsConnector::from(carrier.client_config(Trust::AnyCarrier))
        .connect(ServerName::try_from("localhost").unwrap(), raw)
        .await
        .unwrap();

    let (tcp, acceptor) = raw_acceptor(&carrier).await;
    let endpoint = tls_endpoint(&tcp.local_addr().unwrap().to_string()).unwrap();
    let (link, accepted) = tokio::join!(manager.new_link(endpoint), async {
        acceptor
            .accept(tcp.accept().await.unwrap().0)
            .await
            .unwrap()
    });

    let client = dialer.get_ref().1;
    let server = accepted.get_ref().1;
    for (version, group) in [
        (
            client.protocol_version(),
            client.negotiated_key_exchange_group(),
        ),
        (
            server.protocol_version(),
            server.negotiated_key_exchange_group(),
        ),
    ] {
        assert_eq!(version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(group.unwrap().name(), NamedGroup::X25519MLKEM768);
    }
    let link = link.unwrap();
    assert_eq!(
        link.get_auth_id(),
        &LinkAuthId::KeriTls(cluster_member(NODE))
    );
    let _ = link.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn links_need_a_programmatic_configuration() {
    const MISSING: &str = "Bombay TLS links require programmatic KERI TLS 1.3 configuration";
    let endpoint = || tls_endpoint("127.0.0.1:0").unwrap();
    let (publication, _incoming) = flume::bounded(1);

    let unconfigured = LinkManagerUnicastTls::new(publication.clone());
    let refused = unconfigured.new_listener(endpoint()).await.unwrap_err();
    assert!(refused.to_string().starts_with(MISSING), "{refused}");
    let refused = unconfigured.new_link(endpoint()).await.unwrap_err();
    assert!(refused.to_string().starts_with(MISSING), "{refused}");

    let mut dial_only = open_tls(NODE);
    dial_only.server_config = None;
    let dial_only = LinkManagerUnicastTls::new(publication).with_programmatic_tls(dial_only);
    assert!(dial_only.new_listener(endpoint()).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_configuration_is_read_for_each_connection() {
    let current = Arc::new(Mutex::new(cluster_member("B_before")));
    let mut tls = open_tls(NODE);
    tls.server_config = Some(Arc::new({
        let current = Arc::clone(&current);
        move || Carrier::new(&current.lock().unwrap()).server_config(Trust::AnyCarrier)
    }));
    let (publication, _incoming) = flume::bounded(2);
    let manager = LinkManagerUnicastTls::new(publication).with_programmatic_tls(tls);
    let locator = manager
        .new_listener(tls_endpoint("127.0.0.1:0").unwrap())
        .await
        .unwrap();

    let before = manager.new_link(locator.clone().into()).await.unwrap();
    *current.lock().unwrap() = cluster_member("B_after");
    let after = manager.new_link(locator.into()).await.unwrap();

    assert_eq!(
        [before.get_auth_id(), after.get_auth_id()],
        [
            &LinkAuthId::KeriTls(cluster_member("B_before")),
            &LinkAuthId::KeriTls(cluster_member("B_after")),
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peers_without_a_verified_identity_never_become_links() {
    let (publication, incoming) = flume::bounded(1);
    let mut tls = open_tls(NODE);
    tls.extract_peer_identity = Arc::new(|_, _| Err("the peer was revoked".into()));
    let manager = LinkManagerUnicastTls::new(publication).with_programmatic_tls(tls);
    let locator = manager
        .new_listener(tls_endpoint("127.0.0.1:0").unwrap())
        .await
        .unwrap();

    // Inbound: the handshake completes, then the socket is closed without a link.
    let raw = TcpStream::connect(locator.address().as_str())
        .await
        .unwrap();
    let carrier = Carrier::new(&cluster_member(NODE));
    let mut dialer = TlsConnector::from(carrier.client_config(Trust::AnyCarrier))
        .connect(ServerName::try_from("localhost").unwrap(), raw)
        .await
        .unwrap();
    let closed = timeout(TLS_IO_WAIT, dialer.read(&mut [0_u8; 1]))
        .await
        .unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    assert!(incoming.is_empty());

    // Outbound.
    let refused = manager.new_link(locator.into()).await.unwrap_err();
    assert!(
        refused.to_string().contains("the peer was revoked"),
        "{refused}"
    );
    assert!(incoming.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_that_asks_for_no_certificate_yields_no_link() {
    let (publication, incoming) = flume::bounded(1);
    let mut tls = open_tls(NODE);
    let anonymous = Carrier::new(&cluster_member(NODE)).server_config_without_client_auth();
    tls.server_config = Some(Arc::new(move || Arc::clone(&anonymous)));
    let manager = LinkManagerUnicastTls::new(publication).with_programmatic_tls(tls);
    let locator = manager
        .new_listener(tls_endpoint("127.0.0.1:0").unwrap())
        .await
        .unwrap();

    let link = manager.new_link(locator.into()).await.unwrap();
    let closed = timeout(TLS_IO_WAIT, link.read(&mut [0_u8; 1], None))
        .await
        .unwrap();
    assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    assert!(incoming.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn link_closes_when_the_certificate_of_its_peer_expires() {
    let (publication, _incoming) = flume::bounded(1);
    let manager = tls_manager(publication);
    let carrier = Carrier::expiring_in(&cluster_member(NODE), Duration::from_secs(2));
    let (tcp, acceptor) = raw_acceptor(&carrier).await;
    let endpoint = EndPoint::new(
        "tls",
        tcp.local_addr().unwrap().to_string(),
        "",
        "close_link_on_expiration=true",
    )
    .unwrap();

    let (link, mut accepted) = tokio::join!(manager.new_link(endpoint), async {
        acceptor
            .accept(tcp.accept().await.unwrap().0)
            .await
            .unwrap()
    });
    let _link = link.unwrap();
    let closed = timeout(TLS_IO_WAIT, accepted.read(&mut [0_u8; 1]))
        .await
        .expect("the link outlived the certificate of its peer");
    assert_eq!(closed.unwrap(), 0);
}
