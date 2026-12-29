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
use std::{
    io,
    net::{SocketAddr, ToSocketAddrs},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls_pki_types::ServerName;
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::task::TaskTracker;
use zenoh_config::Config as ZenohConfig;
use zenoh_link_commons::{
    parse_dscp,
    tcp::TcpSocketConfig,
    tls::config::{
        TLS_CLOSE_LINK_ON_EXPIRATION, TLS_CLOSE_LINK_ON_EXPIRATION_DEFAULT,
        TLS_HANDSHAKE_TIMEOUT_MS, TLS_HANDSHAKE_TIMEOUT_MS_DEFAULT,
    },
    ConfigurationInspector, BIND_INTERFACE, BIND_SOCKET, TCP_SO_RCV_BUF, TCP_SO_SND_BUF,
};
use zenoh_protocol::core::{
    endpoint::{Address, Config},
    parameters,
};
use zenoh_result::{bail, zerror, ZResult};

/// Endpoint option prefixes that used to select PEM credentials and CA roots.
/// They are refused rather than ignored, so stale configuration cannot look effective.
const REFUSED_CREDENTIAL_OPTIONS: [&str; 5] = [
    "root_ca_certificate",
    "listen_private_key",
    "listen_certificate",
    "connect_private_key",
    "connect_certificate",
];
const REFUSED_PUBLIC_PKI_OPTION: &str = "use_public_pki";

/// The TLS 1.3 provider for Bombay links. `X25519MLKEM768` is its most preferred
/// key exchange group. The provider is returned, not installed process-wide.
pub fn default_pq_tls13_provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

#[derive(Default, Clone, Copy, Debug)]
pub struct TlsConfigurator;

impl ConfigurationInspector<ZenohConfig> for TlsConfigurator {
    fn inspect_config(&self, config: &ZenohConfig) -> ZResult<String> {
        let c = config.transport().link().tls();

        for (option, configured) in [
            (
                "root_ca_certificate",
                c.root_ca_certificate().is_some() || c.root_ca_certificate_base64().is_some(),
            ),
            (
                "listen_private_key",
                c.listen_private_key().is_some() || c.listen_private_key_base64().is_some(),
            ),
            (
                "listen_certificate",
                c.listen_certificate().is_some() || c.listen_certificate_base64().is_some(),
            ),
            (
                "connect_private_key",
                c.connect_private_key().is_some() || c.connect_private_key_base64().is_some(),
            ),
            (
                "connect_certificate",
                c.connect_certificate().is_some() || c.connect_certificate_base64().is_some(),
            ),
            (
                REFUSED_PUBLIC_PKI_OPTION,
                c.use_public_pki().unwrap_or(false),
            ),
        ] {
            if configured {
                return refuse_option(option);
            }
        }

        let close_link_on_expiration = c
            .close_link_on_expiration()
            .unwrap_or(TLS_CLOSE_LINK_ON_EXPIRATION_DEFAULT)
            .to_string();
        let rx_buffer_size = c.so_rcvbuf().map(|size| size.to_string());
        let tx_buffer_size = c.so_sndbuf().map(|size| size.to_string());

        Ok(parameters::from_iter(
            [
                Some((
                    TLS_CLOSE_LINK_ON_EXPIRATION,
                    close_link_on_expiration.as_str(),
                )),
                rx_buffer_size.as_deref().map(|size| (TCP_SO_RCV_BUF, size)),
                tx_buffer_size.as_deref().map(|size| (TCP_SO_SND_BUF, size)),
            ]
            .into_iter()
            .flatten(),
        ))
    }
}

fn refuse_option<T>(option: &str) -> ZResult<T> {
    bail!(
        "TLS option '{option}' is not supported: Bombay TLS links take their credentials and \
         verifiers from a programmatic KERI TLS 1.3 configuration, never from PEM files or CA roots"
    )
}

/// The socket and lifetime options of one TLS endpoint.
pub(crate) struct TlsEndpointOptions<'a> {
    pub(crate) handshake_timeout: Duration,
    pub(crate) close_link_on_expiration: bool,
    pub(crate) tcp_socket_config: TcpSocketConfig<'a>,
}

impl<'a> TlsEndpointOptions<'a> {
    pub(crate) async fn new(
        config: &'a Config<'_>,
        connection: &mut TlsResources,
    ) -> ZResult<Self> {
        for (option, value) in config.iter() {
            if REFUSED_CREDENTIAL_OPTIONS
                .iter()
                .any(|refused| option.starts_with(refused))
                || (option == REFUSED_PUBLIC_PKI_OPTION && value != "false")
            {
                return refuse_option(option);
            }
        }

        let bind_socket = match config.get(BIND_SOCKET) {
            Some(address) => Some(get_tls_addr(&Address::from(address), connection).await?),
            None => None,
        };

        Ok(Self {
            handshake_timeout: Duration::from_millis(
                parse_option(config, TLS_HANDSHAKE_TIMEOUT_MS)?
                    .unwrap_or(TLS_HANDSHAKE_TIMEOUT_MS_DEFAULT),
            ),
            close_link_on_expiration: parse_option(config, TLS_CLOSE_LINK_ON_EXPIRATION)?
                .unwrap_or(TLS_CLOSE_LINK_ON_EXPIRATION_DEFAULT),
            tcp_socket_config: TcpSocketConfig::new(
                parse_option(config, TCP_SO_SND_BUF)?,
                parse_option(config, TCP_SO_RCV_BUF)?,
                config.get(BIND_INTERFACE),
                bind_socket,
                parse_dscp(config)?,
            ),
        })
    }
}

fn parse_option<T>(config: &Config<'_>, option: &str) -> ZResult<Option<T>>
where
    T: FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    config
        .get(option)
        .map(|value| {
            value
                .parse()
                .map_err(|e| zerror!(e => "Invalid TLS option {option}={value}").into())
        })
        .transpose()
}

#[derive(Default)]
pub(crate) struct TlsResources {
    pub(crate) permit: Option<OwnedSemaphorePermit>,
    pub(crate) tasks: TaskTracker,
}

async fn join_blocking<T: Send + 'static>(
    connection: &mut TlsResources,
    operation: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let permit = connection.permit.take();
    // A detached result releases its connection slot before reporting the work
    // finished. A live connector takes the slot back before releasing the token.
    let finished = connection.tasks.token();
    let (result, permit, finished) =
        tokio::task::spawn_blocking(move || (operation(), permit, finished))
            .await
            .map_err(io::Error::other)?;
    connection.permit = permit;
    drop(finished);
    result
}

pub(crate) async fn get_tls_addr(
    address: &Address<'_>,
    connection: &mut TlsResources,
) -> ZResult<SocketAddr> {
    if let Ok(socket) = address.as_str().parse::<SocketAddr>() {
        return Ok(socket);
    }
    let host = address.as_str().to_owned();
    match join_blocking(connection, move || host.to_socket_addrs())
        .await?
        .next()
    {
        Some(addr) => Ok(addr),
        None => bail!("Couldn't resolve TLS locator address: {}", address),
    }
}

pub fn get_tls_host<'a>(address: &'a Address<'a>) -> ZResult<&'a str> {
    Ok(address
        .as_str()
        .rsplit_once(':')
        .ok_or_else(|| zerror!("Invalid TLS address"))?
        .0)
}

pub fn get_tls_server_name<'a>(address: &'a Address<'a>) -> ZResult<ServerName<'a>> {
    let host = get_tls_host(address)?;
    // Locators bracket IPv6 literals, server names do not.
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    Ok(ServerName::try_from(host).map_err(|e| zerror!(e))?)
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{mpsc, Arc},
        time::Duration,
    };

    use rustls::NamedGroup;
    use tokio::sync::{oneshot, Semaphore, TryAcquireError};
    use zenoh_config::Config as ZenohConfig;
    use zenoh_link_commons::ConfigurationInspector;
    use zenoh_protocol::core::{endpoint::Address, EndPoint};

    use super::{
        default_pq_tls13_provider, get_tls_server_name, join_blocking, TlsConfigurator,
        TlsEndpointOptions, TLS_HANDSHAKE_TIMEOUT_MS_DEFAULT,
    };

    #[test]
    fn default_provider_prefers_the_hybrid_post_quantum_group() {
        let groups = default_pq_tls13_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect::<Vec<_>>();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
    }

    #[test]
    fn session_configuration_refuses_every_pem_and_ca_option() {
        for option in [
            "root_ca_certificate",
            "root_ca_certificate_base64",
            "listen_private_key",
            "listen_private_key_base64",
            "listen_certificate",
            "listen_certificate_base64",
            "connect_private_key",
            "connect_private_key_base64",
            "connect_certificate",
            "connect_certificate_base64",
        ] {
            let mut config = ZenohConfig::default();
            config
                .insert_json5(&format!("transport/link/tls/{option}"), "'credential'")
                .unwrap();
            let refusal = TlsConfigurator.inspect_config(&config).unwrap_err();
            let named = option.trim_end_matches("_base64");
            assert!(
                refusal
                    .to_string()
                    .starts_with(&format!("TLS option '{named}' is not supported")),
                "{option}: {refusal}"
            );
        }
        let mut config = ZenohConfig::default();
        config
            .insert_json5("transport/link/tls/use_public_pki", "true")
            .unwrap();
        let refusal = TlsConfigurator.inspect_config(&config).unwrap_err();
        assert!(refusal
            .to_string()
            .starts_with("TLS option 'use_public_pki' is not supported"));
    }

    #[test]
    fn session_configuration_keeps_socket_and_expiration_options() {
        let mut config = ZenohConfig::default();
        assert_eq!(
            TlsConfigurator.inspect_config(&config).unwrap(),
            "close_link_on_expiration=false"
        );
        for (option, value) in [
            ("use_public_pki", "false"),
            ("close_link_on_expiration", "true"),
            ("so_rcvbuf", "8192"),
            ("so_sndbuf", "4096"),
        ] {
            config
                .insert_json5(&format!("transport/link/tls/{option}"), value)
                .unwrap();
        }
        let options = TlsConfigurator.inspect_config(&config).unwrap();
        let endpoint = EndPoint::new("tls", "localhost:0", "", options).unwrap();
        let selected = endpoint.config();
        assert_eq!(selected.get("close_link_on_expiration"), Some("true"));
        assert_eq!(selected.get("so_rcvbuf"), Some("8192"));
        assert_eq!(selected.get("so_sndbuf"), Some("4096"));
        assert_eq!(selected.iter().count(), 3);
    }

    #[test]
    fn server_name_accepts_bracketed_ipv6_literals() {
        for (address, expected) in [
            ("[::1]:7447", "::1"),
            ("127.0.0.1:7447", "127.0.0.1"),
            ("localhost:7447", "localhost"),
        ] {
            let address = Address::from(address);
            assert_eq!(get_tls_server_name(&address).unwrap().to_str(), expected);
        }
        assert!(get_tls_server_name(&Address::from("localhost")).is_err());
    }

    #[tokio::test]
    async fn endpoint_options_refuse_pem_and_ca_options() {
        for (option, value) in [
            ("root_ca_certificate_file", "ca.pem"),
            ("root_ca_certificate_raw", ""),
            ("listen_private_key_base64", "AA=="),
            ("listen_certificate_file", "cert.pem"),
            ("connect_private_key_raw", "key"),
            ("connect_certificate_file", "cert.pem"),
            ("use_public_pki", "true"),
            ("use_public_pki", "malformed"),
        ] {
            let endpoint =
                EndPoint::new("tls", "localhost:0", "", format!("{option}={value}")).unwrap();
            let configuration = endpoint.config();
            let Err(refusal) =
                TlsEndpointOptions::new(&configuration, &mut Default::default()).await
            else {
                panic!("{option}={value} was accepted");
            };
            assert!(
                refusal
                    .to_string()
                    .starts_with(&format!("TLS option '{option}' is not supported")),
                "{refusal}"
            );
        }
    }

    #[tokio::test]
    async fn endpoint_options_parse_exact_values_and_refuse_malformed_ones() {
        let endpoint = EndPoint::new("tls", "localhost:0", "", "").unwrap();
        let configuration = endpoint.config();
        let defaults = TlsEndpointOptions::new(&configuration, &mut Default::default())
            .await
            .unwrap();
        assert_eq!(
            defaults.handshake_timeout,
            Duration::from_millis(TLS_HANDSHAKE_TIMEOUT_MS_DEFAULT)
        );
        assert!(!defaults.close_link_on_expiration);

        let endpoint = EndPoint::new(
            "tls",
            "localhost:0",
            "",
            "close_link_on_expiration=true;tls_handshake_timeout_ms=7;use_public_pki=false",
        )
        .unwrap();
        let configuration = endpoint.config();
        let selected = TlsEndpointOptions::new(&configuration, &mut Default::default())
            .await
            .unwrap();
        assert_eq!(selected.handshake_timeout, Duration::from_millis(7));
        assert!(selected.close_link_on_expiration);

        for malformed in [
            "close_link_on_expiration=maybe",
            "tls_handshake_timeout_ms=-1",
            "so_sndbuf=large",
            "so_rcvbuf=large",
        ] {
            let endpoint = EndPoint::new("tls", "localhost:0", "", malformed).unwrap();
            let configuration = endpoint.config();
            let Err(refusal) =
                TlsEndpointOptions::new(&configuration, &mut Default::default()).await
            else {
                panic!("{malformed} was accepted");
            };
            assert!(
                refusal
                    .to_string()
                    .starts_with(&format!("Invalid TLS option {malformed}")),
                "{refusal}"
            );
        }
    }

    #[tokio::test]
    async fn cancelled_blocking_task_keeps_its_original_connection_slot() {
        let slots = Arc::new(Semaphore::new(1));
        let mut connection = super::TlsResources {
            permit: Some(Arc::clone(&slots).try_acquire_owned().unwrap()),
            ..Default::default()
        };
        let reads = connection.tasks.clone();
        reads.close();
        let (announce, started) = oneshot::channel();
        let (release, held) = mpsc::channel();
        let mut read = Box::pin(join_blocking(&mut connection, move || {
            announce
                .send(())
                .map_err(|_| io::Error::other("blocking task observer closed"))?;
            held.recv().map_err(io::Error::other)?;
            Ok(vec![1, 2, 3])
        }));
        let began = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                result = started => result.map_err(io::Error::other),
                _ = &mut read => Err(io::Error::other("blocking task completed before release")),
            }
        })
        .await;
        drop(read);
        drop(connection);
        let busy = Arc::clone(&slots).try_acquire_owned().err();
        assert!(!reads.is_empty());
        let released = release.send(());
        tokio::time::timeout(Duration::from_secs(5), reads.wait())
            .await
            .unwrap();
        assert_eq!(slots.available_permits(), 1);
        let replacement =
            tokio::time::timeout(Duration::from_secs(5), Arc::clone(&slots).acquire_owned()).await;
        assert!(matches!(began, Ok(Ok(()))));
        assert!(released.is_ok());
        assert_eq!(busy, Some(TryAcquireError::NoPermits));
        let mut replacement = super::TlsResources {
            permit: Some(replacement.unwrap().unwrap()),
            ..Default::default()
        };
        let bytes = join_blocking(&mut replacement, || Ok(vec![4, 5])).await;
        let held_after_join = Arc::clone(&slots).try_acquire_owned().err();
        drop(replacement);
        let after_drop = slots.try_acquire_owned();
        assert_eq!(bytes.unwrap(), [4, 5]);
        assert_eq!(held_after_join, Some(TryAcquireError::NoPermits));
        assert!(after_drop.is_ok());
    }
}
