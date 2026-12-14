use anyhow::{Context, Result};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::crypto::verify_tls13_signature;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct BrainTlsIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub cert_sha256: String,
}

pub fn cert_sha256_hex(cert_der: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(cert_der);
    hex::encode(h.finalize())
}

/// Generates or loads the brain's self-signed X.509 identity in `%LOCALAPPDATA%\nexii\secrets\`.
/// Note: private key is stored encrypted when using `seal_fn` / `unseal_fn` (e.g. DPAPI on Windows).
pub fn load_or_create_brain_tls(
    secrets_dir: &Path,
    extra_sans: &[String],
    seal_fn: impl Fn(&[u8]) -> Result<Vec<u8>>,
    unseal_fn: impl Fn(&[u8]) -> Result<Vec<u8>>,
) -> Result<BrainTlsIdentity> {
    std::fs::create_dir_all(secrets_dir)?;
    let cert_path = secrets_dir.join("brain_cert.der");
    let key_path = secrets_dir.join("brain_key.dpapi");

    if cert_path.exists() && key_path.exists() {
        let cert_der = std::fs::read(&cert_path).context("reading brain_cert.der")?;
        let sealed_key = std::fs::read(&key_path).context("reading brain_key.dpapi")?;
        let key_der = unseal_fn(&sealed_key).context("unsealing brain_key.dpapi")?;
        let cert_sha256 = cert_sha256_hex(&cert_der);
        return Ok(BrainTlsIdentity {
            cert_der,
            key_der,
            cert_sha256,
        });
    }

    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "nexii-brain");
    params
        .subject_alt_names
        .push(SanType::DnsName("localhost".try_into()?));
    params
        .subject_alt_names
        .push(SanType::DnsName("nexii-brain.local".try_into()?));
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::from([127, 0, 0, 1])));
    for san in extra_sans {
        if let Ok(ip) = san.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else if let Ok(dns) = san.clone().try_into() {
            params.subject_alt_names.push(SanType::DnsName(dns));
        }
    }

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();
    let cert_sha256 = cert_sha256_hex(&cert_der);

    std::fs::write(&cert_path, &cert_der)?;
    let sealed = seal_fn(&key_der)?;
    std::fs::write(&key_path, sealed)?;

    Ok(BrainTlsIdentity {
        cert_der,
        key_der,
        cert_sha256,
    })
}

#[allow(deprecated)]
pub fn server_tls_config(identity: &BrainTlsIdentity) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(default_provider());
    let cert = CertificateDer::from(identity.cert_der.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_der.clone()));
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: Option<[u8; 32]>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    observed_sha256: std::sync::Mutex<Option<String>>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let mut h = Sha256::new();
        h.update(end_entity.as_ref());
        let actual: [u8; 32] = h.finalize().into();

        if let Some(expected) = self.expected_sha256 {
            if bool::from(actual.ct_eq(&expected)) {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(TlsError::General(format!(
                    "TLS pin mismatch: server presented {} != expected {}",
                    hex::encode(actual),
                    hex::encode(expected)
                )))
            }
        } else {
            // Pairing-only TOFU capture (paired session immediately verifies via 6-digit HMAC proof)
            *self.observed_sha256.lock().expect("observed mutex") = Some(hex::encode(actual));
            Ok(ServerCertVerified::assertion())
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General(
            "TLS 1.2 disabled; TLS 1.3 required".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
pub fn client_tls_config_pinned(expected_sha256_hex: &str) -> Result<Arc<ClientConfig>> {
    let decoded = hex::decode(expected_sha256_hex.trim()).context("invalid cert pin hex")?;
    let expected: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("cert pin must be 32-byte SHA-256 hex"))?;

    let provider = Arc::new(default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        expected_sha256: Some(expected),
        provider: provider.clone(),
        observed_sha256: std::sync::Mutex::new(None),
    });

    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Client TLS config used ONLY during initial 6-digit pairing to capture the cert fingerprint,
/// which is then authenticated via the 6-digit pairing proof and pinned permanently.
#[allow(deprecated)]
pub fn client_tls_config_for_pairing()
-> Result<(Arc<ClientConfig>, Arc<std::sync::Mutex<Option<String>>>)> {
    let provider = Arc::new(default_provider());
    let verifier = Arc::new(PinnedCertVerifier {
        expected_sha256: None,
        provider: provider.clone(),
        observed_sha256: std::sync::Mutex::new(None),
    });
    let observed_ref = Arc::new(std::sync::Mutex::new(None));
    // Expose a small wrapper or read from verifier directly — reuse verifier via wrapper:
    #[derive(Debug)]
    struct CapturingVerifier {
        inner: Arc<PinnedCertVerifier>,
        out: Arc<std::sync::Mutex<Option<String>>>,
    }
    impl ServerCertVerifier for CapturingVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp_response: &[u8],
            now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, TlsError> {
            let res = self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            )?;
            let obs = self.inner.observed_sha256.lock().unwrap().clone();
            *self.out.lock().unwrap() = obs;
            Ok(res)
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
            self.inner.verify_tls12_signature(m, c, d)
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
            self.inner.verify_tls13_signature(m, c, d)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    let cap = Arc::new(CapturingVerifier {
        inner: verifier,
        out: observed_ref.clone(),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(cap)
        .with_no_client_auth();
    Ok((Arc::new(cfg), observed_ref))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn generates_and_verifies_pinned_tls_identity() {
        let dir = TempDir::new().unwrap();
        let id = load_or_create_brain_tls(dir.path(), &[], |b| Ok(b.to_vec()), |b| Ok(b.to_vec()))
            .unwrap();
        let _srv = server_tls_config(&id).unwrap();
        let _cli = client_tls_config_pinned(&id.cert_sha256).unwrap();

        // Wrong pin format fails
        assert!(client_tls_config_pinned("deadbeef").is_err());
    }
}
