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

//! Test-only KERI stand-ins for the programmatic TLS 1.3 configuration.
//!
//! A carrier is a self-signed leaf certificate whose identity sits in a critical
//! X.509v3 extension. The verifier here checks the identity against a fixed list of
//! AIDs, where Bombay checks a key event log.

use std::{fmt, sync::Arc, time::Duration};

use rcgen::{CertificateParams, CustomExtension, IsCa, KeyPair, PKCS_ED25519};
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
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig,
    SignatureScheme,
};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509Certificate};
use zenoh_link_commons::{ProgrammaticTlsConfig, VerifiedLinkIdentity, VerifiedLinkScope};
use zenoh_result::{bail, zerror, ZResult};

const IDENTITY_OID: [u64; 9] = [1, 3, 6, 1, 4, 1, 99999, 28, 1];
const IDENTITY_OID_TEXT: &str = "1.3.6.1.4.1.99999.28.1";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Which carriers a node accepts.
#[derive(Clone, Debug)]
pub enum Trust {
    AnyCarrier,
    Nodes(Vec<String>),
}

impl Trust {
    pub fn nodes<const N: usize>(nodes: [&str; N]) -> Self {
        Self::Nodes(nodes.into_iter().map(str::to_owned).collect())
    }

    fn admits(&self, identity: &VerifiedLinkIdentity) -> bool {
        match self {
            Self::AnyCarrier => true,
            Self::Nodes(nodes) => nodes.iter().any(|node| **node == *identity.node_aid),
        }
    }
}

pub fn cluster_member(node_aid: &str) -> VerifiedLinkIdentity {
    identity(node_aid, VerifiedLinkScope::ClusterMember)
}

pub fn cluster_router(node_aid: &str) -> VerifiedLinkIdentity {
    identity(node_aid, VerifiedLinkScope::ClusterRouter)
}

pub fn federated(node_aid: &str) -> VerifiedLinkIdentity {
    identity(node_aid, VerifiedLinkScope::FederatedPointToPoint)
}

fn identity(node_aid: &str, link_scope: VerifiedLinkScope) -> VerifiedLinkIdentity {
    VerifiedLinkIdentity {
        node_aid: node_aid.into(),
        runtime_id: format!("rt-{node_aid}").into(),
        link_scope,
    }
}

/// A self-signed leaf certificate that carries a node identity.
#[derive(Clone)]
pub struct Carrier {
    certificate: CertificateDer<'static>,
    certified: Arc<CertifiedKey>,
}

impl Carrier {
    pub fn new(identity: &VerifiedLinkIdentity) -> Self {
        Self::expiring_in(identity, DAY)
    }

    pub fn expiring_in(identity: &VerifiedLinkIdentity, lifetime: Duration) -> Self {
        Self::with_extension(Some(identity), lifetime)
    }

    /// A well-formed certificate without any identity extension.
    pub fn anonymous() -> Self {
        Self::with_extension(None, DAY)
    }

    fn with_extension(identity: Option<&VerifiedLinkIdentity>, lifetime: Duration) -> Self {
        let key = KeyPair::generate_for(&PKCS_ED25519).expect("generate a carrier key");
        let mut params =
            CertificateParams::new(vec!["localhost".to_owned()]).expect("carrier parameters");
        params.is_ca = IsCa::NoCa;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - DAY;
        params.not_after = now + lifetime;
        params
            .custom_extensions
            .extend(identity.map(identity_extension));
        let certificate = params
            .self_signed(&key)
            .expect("self-sign the carrier")
            .der()
            .clone();
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signer = provider()
            .key_provider
            .load_private_key(key)
            .expect("load the carrier key");
        // `with_single_cert` cannot be used: webpki refuses unknown critical extensions.
        let certified = Arc::new(CertifiedKey::new(vec![certificate.clone()], signer));
        Self {
            certificate,
            certified,
        }
    }

    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    fn resolver(&self) -> Arc<SingleCertAndKey> {
        Arc::new(SingleCertAndKey::from(Arc::clone(&self.certified)))
    }

    pub fn server_config(&self, trust: Trust) -> Arc<ServerConfig> {
        let provider = provider();
        let mut config = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&TLS13])
            .expect("the provider supports TLS 1.3")
            .with_client_cert_verifier(Arc::new(CarrierVerifier { trust, provider }))
            .with_cert_resolver(self.resolver());
        config.send_tls13_tickets = 0;
        Arc::new(config)
    }

    /// A server that never asks the client for a certificate.
    pub fn server_config_without_client_auth(&self) -> Arc<ServerConfig> {
        Arc::new(
            ServerConfig::builder_with_provider(provider())
                .with_protocol_versions(&[&TLS13])
                .expect("the provider supports TLS 1.3")
                .with_no_client_auth()
                .with_cert_resolver(self.resolver()),
        )
    }

    pub fn client_config(&self, trust: Trust) -> Arc<ClientConfig> {
        let provider = provider();
        let mut config = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&TLS13])
            .expect("the provider supports TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CarrierVerifier { trust, provider }))
            .with_client_cert_resolver(self.resolver());
        config.resumption = Resumption::disabled();
        Arc::new(config)
    }

    pub fn programmatic_tls(&self, trust: Trust) -> ProgrammaticTlsConfig {
        let server = self.server_config(trust.clone());
        let client = self.client_config(trust);
        ProgrammaticTlsConfig {
            server_config: Some(Arc::new(move || Arc::clone(&server))),
            client_config: Arc::new(move |_| Ok(Arc::clone(&client))),
            extract_peer_identity: Arc::new(|certificates, _| read_identity(&certificates[0])),
        }
    }
}

impl fmt::Debug for Carrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Carrier").finish_non_exhaustive()
    }
}

/// The TLS policy of a node that accepts the given carriers.
pub fn programmatic_tls(identity: &VerifiedLinkIdentity, trust: Trust) -> ProgrammaticTlsConfig {
    Carrier::new(identity).programmatic_tls(trust)
}

/// The TLS policy of a cluster member that accepts every well-formed carrier.
pub fn open_tls(node_aid: &str) -> ProgrammaticTlsConfig {
    programmatic_tls(&cluster_member(node_aid), Trust::AnyCarrier)
}

/// Read the identity out of a carrier certificate.
pub fn read_identity(certificate: &CertificateDer<'_>) -> ZResult<VerifiedLinkIdentity> {
    let (_, certificate) = X509Certificate::from_der(certificate)?;
    let extension = certificate
        .extensions()
        .iter()
        .find(|extension| extension.oid.to_id_string() == IDENTITY_OID_TEXT)
        .ok_or_else(|| zerror!("the certificate carries no identity"))?;
    if !extension.critical {
        bail!("the identity extension is not critical");
    }
    let mut fields = std::str::from_utf8(extension.value)?.split('\n');
    let (Some(scope), Some(node_aid), Some(runtime_id), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        bail!("malformed identity extension");
    };
    Ok(VerifiedLinkIdentity {
        node_aid: node_aid.into(),
        runtime_id: runtime_id.into(),
        link_scope: match scope {
            "cluster" => VerifiedLinkScope::ClusterMember,
            "router" => VerifiedLinkScope::ClusterRouter,
            "federated" => VerifiedLinkScope::FederatedPointToPoint,
            unknown => bail!("unknown link scope {unknown}"),
        },
    })
}

fn identity_extension(identity: &VerifiedLinkIdentity) -> CustomExtension {
    let scope = match identity.link_scope {
        VerifiedLinkScope::ClusterMember => "cluster",
        VerifiedLinkScope::ClusterRouter => "router",
        VerifiedLinkScope::FederatedPointToPoint => "federated",
    };
    let content = format!("{scope}\n{}\n{}", identity.node_aid, identity.runtime_id);
    let mut extension = CustomExtension::from_oid_content(&IDENTITY_OID, content.into_bytes());
    extension.set_criticality(true);
    extension
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

#[derive(Debug)]
struct CarrierVerifier {
    trust: Trust,
    provider: Arc<CryptoProvider>,
}

impl CarrierVerifier {
    fn check(&self, certificate: &CertificateDer<'_>) -> Result<(), Error> {
        let identity = read_identity(certificate).map_err(|e| Error::General(e.to_string()))?;
        if self.trust.admits(&identity) {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn check_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let (_, certificate) = X509Certificate::from_der(certificate)
            .map_err(|e| Error::General(format!("the peer certificate is malformed: {e}")))?;
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(certificate.public_key().raw),
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn refuse_tls12() -> Result<HandshakeSignatureValid, Error> {
    Err(Error::General("TLS 1.2 is not supported".to_owned()))
}

impl ServerCertVerifier for CarrierVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(end_entity)
            .map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        refuse_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

impl ClientCertVerifier for CarrierVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(end_entity)
            .map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        refuse_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.check_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}
