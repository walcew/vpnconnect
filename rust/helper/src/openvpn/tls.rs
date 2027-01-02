//! O TLS que corre dentro do canal de controle: o certificado do cliente, a conferência do
//! certificado do gateway contra o arquivo e os motivos das recusas em texto claro.

use std::sync::Arc;

use data_encoding::BASE64;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_cert_signed_by_trust_anchor, Resumption};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::version::{TLS12, TLS13};
use rustls::{AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, Error, PeerIncompatible, RootCertStore, SignatureScheme};
use x509_parser::oid_registry::{asn1_rs::oid, OID_PKCS1_MD5WITHRSAENC, OID_PKCS1_SHA1WITHRSA};
use x509_parser::objects::{oid2abbrev, oid_registry};
use x509_parser::parse_x509_certificate;
use x509_parser::public_key::PublicKey;
use x509_parser::x509::{X509Name, X509Version};

use crate::engine::clean;
use crate::profile::{NameMatch, OpenVpn, VerifyName};

const MIN_RSA_BITS: usize = 2048;
const OLD_TLS: &str = "The gateway only offers a TLS version older than 1.2, which is not safe";

/// A configuração do TLS deste Profile. `key` é a chave privada em DER, em base64; os erros nunca a mostram.
pub fn config(file: &OpenVpn, key: Option<&str>) -> Result<Arc<ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    for der in certificates(&file.ca)? {
        roots.add(der).map_err(|_| "Invalid certificate authority in the Profile")?;
    }
    if roots.is_empty() {
        return Err("The Profile has no certificate authority to check the gateway with".into());
    }
    let provider = ring::default_provider();
    let verifier = Verifier {
        ca: certificates(&file.ca)?,
        roots,
        algorithms: provider.signature_verification_algorithms,
        server_usage: file.remote_cert_tls,
        name: file.verify_x509_name.clone(),
    };
    let versions = match file.tls_version_min.as_deref() {
        Some("1.3") => vec![&TLS13],
        // Abaixo da 1.2 o Engine não vai, ainda que o arquivo aceite.
        None | Some("1.0" | "1.1" | "1.2") => vec![&TLS13, &TLS12],
        Some(other) => return Err(format!("Unknown TLS version: {}", clean(other))),
    };
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&versions)
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let chain = certificates(&file.cert)?;
    let mut config = if chain.is_empty() {
        builder.with_no_client_auth()
    } else {
        if let Some(weak) = chain.first().and_then(|c| weak_key(c)) {
            return Err(format!("The Profile's certificate has {}", weak));
        }
        let key = key.filter(|k| !k.is_empty()).ok_or("The Profile's certificate needs its private key")?;
        let key = BASE64.decode(key.as_bytes()).ok().and_then(|k| PrivateKeyDer::try_from(k).ok()).ok_or("Invalid private key")?;
        builder.with_client_auth_cert(chain, key).map_err(|e| match e {
            Error::InconsistentKeys(_) => "The private key is not the one of the Profile's certificate".to_string(),
            _ => "The Profile's certificate or private key is not supported".to_string(),
        })?
    };
    // O protocolo não leva o nome do gateway no TLS, e cada conexão é um login inteiro.
    config.enable_sni = false;
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// O nome que o rustls exige e que, sem SNI, nunca sai daqui.
pub fn unused_name() -> ServerName<'static> {
    ServerName::try_from("openvpn").expect("a valid name")
}

fn certificates(list: &[String]) -> Result<Vec<CertificateDer<'static>>, String> {
    list.iter().map(|c| BASE64.decode(c.as_bytes()).map(CertificateDer::from).map_err(|_| "Invalid certificate in the Profile".into())).collect()
}

/// Por que o TLS falhou, para a pessoa.
pub fn describe(error: Error) -> String {
    match error {
        // Do `Verifier`, já em texto claro.
        Error::General(reason) => reason,
        Error::PeerIncompatible(PeerIncompatible::ServerDoesNotSupportTls12Or13) | Error::AlertReceived(AlertDescription::ProtocolVersion) => OLD_TLS.into(),
        Error::PeerIncompatible(PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig) => "The gateway offers no TLS version the .ovpn file accepts".into(),
        Error::AlertReceived(AlertDescription::HandshakeFailure) => "The gateway accepts none of the TLS ciphers this app considers safe".into(),
        Error::AlertReceived(alert) => format!("The gateway refused the TLS session ({:?})", alert),
        other => format!("TLS handshake failed: {}", other),
    }
}

/// Confere o certificado do gateway como o arquivo manda. O nome do host não entra na conta: no
/// OpenVPN quem diz o nome é o `verify-x509-name`.
#[derive(Debug)]
struct Verifier {
    ca: Vec<CertificateDer<'static>>,
    roots: RootCertStore,
    algorithms: WebPkiSupportedAlgorithms,
    /// O `remote-cert-tls server` do arquivo: o certificado tem de dizer que é de servidor.
    server_usage: bool,
    name: Option<VerifyName>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify(end_entity, intermediates, now).map(|()| ServerCertVerified::assertion()).map_err(Error::General)
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl Verifier {
    fn verify(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], now: UnixTime) -> Result<(), String> {
        let (_, cert) = parse_x509_certificate(end_entity).map_err(|_| "The gateway's certificate cannot be read")?;
        for der in std::iter::once(end_entity).chain(intermediates) {
            // A assinatura de uma autoridade que o gateway manda junto não conta: quem vale é a do arquivo.
            let signature = || weak_signature(der).filter(|_| der == end_entity || !self_signed(der));
            if let Some(weak) = weak_key(der).or_else(signature) {
                return Err(format!("The gateway's certificate has {}", weak));
            }
        }
        if cert.is_ca() {
            return Err("The gateway's certificate is one of a certificate authority (CA:TRUE), not of a gateway".into());
        }
        if cert.version() != X509Version::V3 {
            return Err(format!("The gateway's certificate is X.509 version {}, which is not supported; the gateway needs one of version 3", cert.version().0 + 1));
        }
        ParsedCertificate::try_from(end_entity)
            .and_then(|cert| verify_server_cert_signed_by_trust_anchor(&cert, &self.roots, intermediates, now, self.algorithms.all))
            .map_err(|e| self.refusal(e))?;
        if self.server_usage && !cert.extended_key_usage().ok().flatten().is_some_and(|usage| usage.value.server_auth) {
            return Err(NOT_A_SERVER.into());
        }
        match &self.name {
            Some(expected) if !matches(expected, cert.subject()) => {
                Err(format!("The gateway's certificate is for \"{}\", not for the name in the .ovpn file", clean(&subject(cert.subject()))))
            }
            _ => Ok(()),
        }
    }

    /// Por que o certificado ou a cadeia dele não serve.
    fn refusal(&self, error: Error) -> String {
        let reason = match error {
            Error::InvalidCertificate(CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. }) => return NOT_A_SERVER.into(),
            Error::InvalidCertificate(CertificateError::Expired | CertificateError::ExpiredContext { .. }) => return "The gateway's certificate has expired".into(),
            Error::InvalidCertificate(CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }) => return "The gateway's certificate is not valid yet".into(),
            Error::InvalidCertificate(CertificateError::UnknownIssuer | CertificateError::BadSignature) => None,
            Error::InvalidCertificate(
                CertificateError::UnsupportedSignatureAlgorithmContext { .. } | CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. },
            ) => return "The gateway's certificate is signed with an algorithm that is not supported".into(),
            Error::InvalidCertificate(CertificateError::Other(reason)) => Some(reason.to_string()),
            other => Some(other.to_string()),
        };
        // Uma autoridade de chave curta aparece como assinatura inválida.
        if let Some(weak) = self.ca.iter().find_map(|ca| weak_key(ca)) {
            return format!("The certificate authority in the .ovpn file has {}", weak);
        }
        match reason {
            Some(reason) => format!("The gateway's certificate is not accepted: {}", clean(&reason)),
            None => "The gateway's certificate was not issued by the certificate authority in the .ovpn file".into(),
        }
    }
}

const NOT_A_SERVER: &str = "The gateway's certificate is not a server certificate";

/// Chave RSA curta demais para o TLS de hoje.
fn weak_key(der: &[u8]) -> Option<String> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    match cert.public_key().parsed() {
        Ok(PublicKey::RSA(key)) if key.key_size() < MIN_RSA_BITS => {
            Some(format!("an RSA key of {} bits; at least {} are required", key.key_size(), MIN_RSA_BITS))
        }
        _ => None,
    }
}

/// Assinatura com SHA-1 ou MD5.
fn weak_signature(der: &[u8]) -> Option<String> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    let algorithm = &cert.signature_algorithm.algorithm;
    let hash = if *algorithm == OID_PKCS1_MD5WITHRSAENC {
        "MD5"
    } else if [OID_PKCS1_SHA1WITHRSA, oid!(1.2.840.10045.4.1)].contains(algorithm) {
        "SHA-1"
    } else {
        return None;
    };
    Some(format!("a signature with {}, which is not safe; the gateway needs a new one", hash))
}

fn self_signed(der: &[u8]) -> bool {
    parse_x509_certificate(der).is_ok_and(|(_, cert)| cert.subject() == cert.issuer())
}

/// O `verify-x509-name`: o sujeito inteiro, o CN ou o começo do CN.
fn matches(expected: &VerifyName, name: &X509Name) -> bool {
    let common = name.iter_common_name().last().and_then(|cn| cn.as_str().ok());
    match expected.matches {
        NameMatch::Subject => subject(name) == expected.name,
        NameMatch::Name => common == Some(&expected.name),
        NameMatch::NamePrefix => common.is_some_and(|cn| cn.starts_with(&expected.name)),
    }
}

/// O sujeito no formato que o `verify-x509-name` usa: `C=BR, O=Example, CN=vpn.example`.
fn subject(name: &X509Name) -> String {
    let attribute = |a: &x509_parser::x509::AttributeTypeAndValue| {
        // Os nomes curtos do formato do protocolo, que é o do openssl, nos que a biblioteca chama de outro jeito.
        let kind = match oid2abbrev(a.attr_type(), oid_registry()) {
            Ok("Email") => "emailAddress".into(),
            Ok("givenName") => "GN".into(),
            Ok("surname") => "SN".into(),
            Ok("uid") => "UID".into(),
            Ok("streetAddress") => "street".into(),
            Ok(kind) => kind.into(),
            Err(_) => a.attr_type().to_id_string(),
        };
        format!("{}={}", kind, a.as_str().unwrap_or_default())
    };
    let parts = name.iter().map(|rdn| rdn.iter().map(attribute).collect::<Vec<_>>().join(" + "));
    parts.collect::<Vec<_>>().join(", ")
}
