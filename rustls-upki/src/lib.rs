#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

use core::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::hash::{Hash, HashAlgorithm};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertRevocationListError, CertificateError, DigitallySignedStruct, DistinguishedName,
    ExtendedKeyPurpose, RootCertStore, SignatureScheme, SupportedCipherSuite,
};
use upki::revocation::{
    self, CertSerial, CtTimestamp, IssuerSpkiHash, RevocationCheckInput, RevocationStatus, Store,
};
use upki::{self, Config, ConfigPath, intermediates};
use webpki::sct::Error::UnsupportedSctVersion;
use webpki::{EndEntityCert, ExtendedKeyUsage, InvalidNameContext, PathBuilder, VerifiedPath};

/// A [`ServerCertVerifier`] that uses upki to check revocation status of server certificates.
pub struct ServerVerifier {
    provider: Arc<CryptoProvider>,
    sha256: &'static dyn Hash,
    roots: Arc<RootCertStore>,
    config: Config,
    policy: Policy,
    intermediates: Vec<CertificateDer<'static>>,
}

impl ServerVerifier {
    /// Make a verifier that checks revocation status using upki.
    ///
    /// This first verifies the certificate using the `webpki` crate, against the supplied `roots`.
    /// Any preloaded intermediate certificates (see below) are used as additional candidates
    /// when building a path to one of the `roots`, alongside those sent by the server.
    /// This uses cryptography specified in `provider`.
    ///
    /// `config_path` points to where the upki configuration file can be found -- if it is
    /// [`None`] then it is searched for in usual places.  The configuration file is read and kept
    /// in memory during this construction, so later changes to it will not be respected.
    ///
    /// If the configuration enables intermediate preloading, the intermediate certificates
    /// are also read and kept in memory during this construction.  Later updates to them
    /// are not seen by this verifier: make a new one to pick them up.  It is not an error
    /// if these have not been fetched yet; the verifier then works without them.
    ///
    /// A certificate which is acceptable in the normal way, issued by one of the `roots` and
    /// valid for the given server name, is then checked for revocation.  `policy` controls
    /// whether failures in this process are hard errors.
    pub fn new(
        policy: Policy,
        config_path: Option<PathBuf>,
        roots: Arc<RootCertStore>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, rustls::Error> {
        let sha256 = provider
            .cipher_suites
            .iter()
            .find_map(|scs| {
                let hash = match scs {
                    SupportedCipherSuite::Tls12(tls12) => tls12.common.hash_provider,
                    SupportedCipherSuite::Tls13(tls13) => tls13.common.hash_provider,
                };

                match hash.algorithm() {
                    HashAlgorithm::SHA256 => Some(hash),
                    _ => None,
                }
            })
            .expect("no cipher suites supported with SHA256");

        let config = ConfigPath::new(config_path)
            .and_then(|path| Config::from_file_or_user_default(&path))
            .map_err(|report| rustls::Error::General(report.to_string()))?;

        // Pre-roll storage to check it works, and bring (eg. permanent configuration) errors
        // to forefront prior to any networking.
        let store = Store::from_config(&config);
        if let Err(revocation::Error::NoData { .. }) = store.validate() {
            let _ = policy.missing_data.as_result()?;
        };

        // Preloaded intermediates only ever help path building, so lacking them is not
        // an error.
        let intermediates = match intermediates::load(&config) {
            Ok(intermediates) => intermediates,
            Err(intermediates::Error::NoData { .. }) => Vec::new(),
            Err(error) => return Err(rustls::Error::General(error.to_string())),
        };

        Ok(Self {
            provider,
            sha256,
            roots,
            config,
            policy,
            intermediates,
        })
    }

    /// Determine the revocation status of `ee`.
    ///
    /// This should have been determined to be issued by a trusted root.  `verified_path`
    /// proves this.
    ///
    /// This returns errors only for hard failure cases.
    fn check_revocation_status(
        &self,
        verified_path: &VerifiedPath<'_>,
    ) -> Result<RevocationStatus, rustls::Error> {
        let issuer_spki = verified_path.issuer_spki();
        let issuer_spki_hash = self.sha256.hash(&issuer_spki);
        let issuer_spki_hash = issuer_spki_hash
            .as_ref()
            .try_into()
            .expect("sha256 must have a 32-byte output");

        let mut sct_timestamps = vec![];
        let sct_iter = verified_path
            .end_entity()
            .sct_log_timestamps();
        for ts in sct_iter.map_err(sct_error)? {
            let ts = match ts {
                Ok(ts) => ts,
                Err(UnsupportedSctVersion) => continue,
                Err(error) => return Err(sct_error(error)),
            };
            sct_timestamps.push(CtTimestamp {
                log_id: ts.log_id,
                timestamp: ts.timestamp_ms,
            });
        }

        // Lacking SCTs means we cannot check revocation, and the certificate
        // probably is not publicly trusted anyway.
        if sct_timestamps.is_empty() {
            return self.policy.cert_has_no_scts.as_result();
        }

        let input = RevocationCheckInput::new(
            CertSerial(
                verified_path
                    .end_entity()
                    .serial()
                    .to_vec(),
            ),
            IssuerSpkiHash(issuer_spki_hash),
            sct_timestamps,
        );

        match Store::from_config(&self.config).check(&input) {
            Ok(rs) => Ok(rs),
            Err(revocation::Error::NoData { .. }) => self.policy.missing_data.as_result(),
            Err(e) => Err(rustls::Error::General(e.to_string())),
        }
    }
}

impl ServerCertVerifier for ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ee = EndEntityCert::try_from(end_entity).map_err(webpki_error)?;

        let verified_path = PathBuilder::new(
            // Those sent by the peer are consulted first.
            &[intermediates, &self.intermediates],
            None,
            &ExtendedKeyUsage::SERVER_AUTH,
            self.provider
                .signature_verification_algorithms
                .all,
            &self.roots.roots,
        )
        .build(&ee, now)
        .map_err(webpki_error)?;

        ee.verify_is_valid_for_subject_name(server_name)
            .map_err(webpki_error)?;

        match self.check_revocation_status(&verified_path)? {
            RevocationStatus::NotRevoked => Ok(ServerCertVerified::assertion()),
            RevocationStatus::NotCoveredByRevocationData => self
                .policy
                .cert_not_covered
                .as_result()
                .map(|_| ServerCertVerified::assertion()),
            RevocationStatus::CertainlyRevoked => Err(CertificateError::Revoked.into()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self
                .provider
                .signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self
                .provider
                .signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        None
    }
}

impl fmt::Debug for ServerVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            provider,
            roots,
            policy,
            sha256: _,
            config,
            intermediates,
        } = self;

        f.debug_struct("ServerVerifier")
            .field("provider", &provider)
            .field("roots", &roots)
            .field("config", &config)
            .field("policy", &policy)
            .field("intermediates", &intermediates.len())
            .finish_non_exhaustive()
    }
}

/// Controls the error behavior of this crate.
#[derive(Debug)]
pub struct Policy {
    /// What to do if upki filter data is missing
    pub missing_data: Outcome,

    /// What to do if upki filter data does not cover a certificate
    ///
    /// A certificate can be not covered by the crlite filter if:
    ///
    /// - the data is out of date, perhaps because it has not been fetched recently.
    /// - the data does not cover the certificate, because the backend processing does not cover
    ///   it (at the time of writing, this is the case for some certifcates).
    pub cert_not_covered: Outcome,

    /// What to do if certificate was not logged in CT
    pub cert_has_no_scts: Outcome,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            missing_data: Outcome::Error(rustls::Error::General("upki data is missing".into())),
            cert_not_covered: Outcome::Allowed,
            cert_has_no_scts: Outcome::Allowed,
        }
    }
}

/// For a given item in a [`Policy`], controls what the outcome is.
#[derive(Debug)]
pub enum Outcome {
    /// It's not an error.
    Allowed,

    /// The certificate is treated as revoked.
    TreatAsRevoked,

    /// The given error is returned.
    Error(rustls::Error),
}

impl Outcome {
    fn as_result(&self) -> Result<RevocationStatus, rustls::Error> {
        match self {
            Self::Allowed => Ok(RevocationStatus::NotCoveredByRevocationData),
            Self::TreatAsRevoked => Err(CertificateError::Revoked.into()),
            Self::Error(err) => Err(err.clone()),
        }
    }
}

fn sct_error(error: webpki::sct::Error) -> rustls::Error {
    let message = match error {
        webpki::sct::Error::MalformedSct => "malformed sct",
        UnsupportedSctVersion => "unsupported sct version",
        _ => "unknown sct error",
    };

    rustls::Error::General(message.into())
}

fn webpki_error(error: webpki::Error) -> rustls::Error {
    use webpki::Error::*;
    match error {
        BadDer | BadDerTime | TrailingData(_) => CertificateError::BadEncoding.into(),
        CertNotValidYet { time, not_before } => {
            CertificateError::NotValidYetContext { time, not_before }.into()
        }
        CertExpired { time, not_after } => {
            CertificateError::ExpiredContext { time, not_after }.into()
        }
        InvalidCertValidity => CertificateError::Expired.into(),
        UnknownIssuer => CertificateError::UnknownIssuer.into(),
        CertNotValidForName(InvalidNameContext {
            expected,
            presented,
        }) => CertificateError::NotValidForNameContext {
            expected,
            presented,
        }
        .into(),
        CertRevoked => CertificateError::Revoked.into(),
        UnknownRevocationStatus => CertificateError::UnknownRevocationStatus.into(),
        CrlExpired { time, next_update } => {
            CertificateError::ExpiredRevocationListContext { time, next_update }.into()
        }
        IssuerNotCrlSigner => CertRevocationListError::IssuerInvalidForCrl.into(),

        InvalidSignatureForPublicKey => CertificateError::BadSignature.into(),
        UnsupportedSignatureAlgorithm(cx) => {
            CertificateError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                supported_algorithms: cx.supported_algorithms,
            }
            .into()
        }
        UnsupportedSignatureAlgorithmForPublicKey(cx) => {
            CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                public_key_algorithm_id: cx.public_key_algorithm_id,
            }
            .into()
        }

        InvalidCrlSignatureForPublicKey => CertRevocationListError::BadSignature.into(),
        UnsupportedCrlSignatureAlgorithm(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithmContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                supported_algorithms: cx.supported_algorithms,
            }
            .into()
        }
        UnsupportedCrlSignatureAlgorithmForPublicKey(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithmForPublicKeyContext {
                signature_algorithm_id: cx.signature_algorithm_id,
                public_key_algorithm_id: cx.public_key_algorithm_id,
            }
            .into()
        }

        RequiredEkuNotFound(webpki::RequiredEkuNotFoundContext { required, present }) => {
            rustls::Error::from(CertificateError::InvalidPurposeContext {
                required: ekp_for_values(required.oid_values()),
                presented: present
                    .into_iter()
                    .map(|eku| ekp_for_values(eku.into_iter()))
                    .collect(),
            })
        }

        _ => CertificateError::Other(rustls::OtherError(Arc::new(error))).into(),
    }
}

pub(crate) fn ekp_for_values(values: impl Iterator<Item = usize>) -> ExtendedKeyPurpose {
    let values = values.collect::<Vec<_>>();
    match &*values {
        ExtendedKeyUsage::CLIENT_AUTH_REPR => ExtendedKeyPurpose::ClientAuth,
        ExtendedKeyUsage::SERVER_AUTH_REPR => ExtendedKeyPurpose::ServerAuth,
        _ => ExtendedKeyPurpose::Other(values),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn loads_intermediates() {
        let temp = TempDir::new().unwrap();
        let verifier = verifier(&temp, Path::new(TYPICAL_INTERMEDIATES), true).unwrap();
        assert_eq!(verifier.intermediates.len(), 3);
        assert!(format!("{verifier:?}").contains("intermediates: 3"));
    }

    #[test]
    fn no_intermediates_unless_enabled() {
        let temp = TempDir::new().unwrap();
        let verifier = verifier(&temp, Path::new(TYPICAL_INTERMEDIATES), false).unwrap();
        assert!(verifier.intermediates.is_empty());
    }

    #[test]
    fn tolerates_unfetched_intermediates() {
        let temp = TempDir::new().unwrap();
        let verifier = verifier(&temp, temp.path(), true).unwrap();
        assert!(verifier.intermediates.is_empty());
    }

    #[test]
    fn rejects_corrupt_intermediates() {
        let temp = TempDir::new().unwrap();
        let cache = temp.path().join("intermediates");
        fs::create_dir(&cache).unwrap();
        fs::write(
            cache.join("00.pem"),
            b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let error = verifier(&temp, temp.path(), true).unwrap_err();
        assert!(
            matches!(&error, rustls::Error::General(message) if message.contains("00.pem")),
            "unexpected error {error:?}"
        );
    }

    /// A server which sends only its end-entity certificate can be verified
    /// if (and only if) its intermediate is preloaded.
    #[test]
    fn preloaded_intermediate_completes_path() {
        let pki = Pki::new();
        let temp = TempDir::new().unwrap();
        let cache = temp.path().join("intermediates");
        fs::create_dir(&cache).unwrap();
        // alongside others, which do not help
        for name in ["01.pem", "02.pem", "ff.pem"] {
            fs::copy(
                Path::new(TYPICAL_INTERMEDIATES)
                    .join("intermediates")
                    .join(name),
                cache.join(name),
            )
            .unwrap();
        }
        fs::write(cache.join("80.pem"), &pki.intermediate_pem).unwrap();

        let with = verifier_with_roots(&temp, temp.path(), true, pki.roots()).unwrap();
        assert_eq!(with.intermediates.len(), 4);
        pki.verify(&with, &[]).unwrap();

        let without = verifier_with_roots(&temp, temp.path(), false, pki.roots()).unwrap();
        assert!(without.intermediates.is_empty());
        assert_eq!(
            pki.verify(&without, &[]).unwrap_err(),
            rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)
        );

        // and it still works in the normal way
        pki.verify(&without, core::slice::from_ref(&pki.intermediate))
            .unwrap();
        pki.verify(&with, core::slice::from_ref(&pki.intermediate))
            .unwrap();
    }

    /// Preloaded intermediates are not trusted: one cannot make a path
    /// to a root which is not configured.
    #[test]
    fn preloaded_intermediate_is_not_trusted() {
        let pki = Pki::new();
        let temp = TempDir::new().unwrap();
        let cache = temp.path().join("intermediates");
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join("80.pem"), &pki.intermediate_pem).unwrap();

        // This root has the same name as the one in `pki`, but a different key.
        let other_roots = Pki::new().roots();
        let verifier = verifier_with_roots(&temp, temp.path(), true, other_roots).unwrap();
        assert_eq!(verifier.intermediates.len(), 1);
        assert_eq!(
            pki.verify(&verifier, &[]).unwrap_err(),
            rustls::Error::InvalidCertificate(CertificateError::BadSignature)
        );

        let no_roots = verifier_with_roots(&temp, temp.path(), true, RootCertStore::empty());
        assert_eq!(
            pki.verify(&no_roots.unwrap(), &[])
                .unwrap_err(),
            rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer)
        );
    }

    /// A root, an intermediate it issued, and an end-entity issued by that.
    struct Pki {
        root: CertificateDer<'static>,
        intermediate: CertificateDer<'static>,
        intermediate_pem: String,
        end_entity: CertificateDer<'static>,
    }

    impl Pki {
        fn new() -> Self {
            let root_key = KeyPair::generate().unwrap();
            let root_params = ca_params("test root");
            let root = root_params
                .self_signed(&root_key)
                .unwrap();
            let root_issuer = Issuer::from_params(&root_params, &root_key);

            let intermediate_key = KeyPair::generate().unwrap();
            let intermediate_params = ca_params("test intermediate");
            let intermediate = intermediate_params
                .signed_by(&intermediate_key, &root_issuer)
                .unwrap();
            let intermediate_issuer = Issuer::from_params(&intermediate_params, &intermediate_key);

            let end_entity = CertificateParams::new(vec![SERVER_NAME.to_string()])
                .unwrap()
                .signed_by(&KeyPair::generate().unwrap(), &intermediate_issuer)
                .unwrap();

            Self {
                root: root.der().clone(),
                intermediate: intermediate.der().clone(),
                intermediate_pem: intermediate.pem(),
                end_entity: end_entity.der().clone(),
            }
        }

        fn roots(&self) -> RootCertStore {
            let mut roots = RootCertStore::empty();
            roots.add(self.root.clone()).unwrap();
            roots
        }

        /// Verify the end-entity, as if the server also sent `intermediates`.
        fn verify(
            &self,
            verifier: &ServerVerifier,
            intermediates: &[CertificateDer<'static>],
        ) -> Result<ServerCertVerified, rustls::Error> {
            verifier.verify_server_cert(
                &self.end_entity,
                intermediates,
                &ServerName::try_from(SERVER_NAME).unwrap(),
                &[],
                UnixTime::now(),
            )
        }
    }

    fn ca_params(common_name: &str) -> CertificateParams {
        let mut params = CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    }

    /// Make a verifier whose configuration lives in `temp` and uses `cache_dir`.
    fn verifier(
        temp: &TempDir,
        cache_dir: &Path,
        intermediates: bool,
    ) -> Result<ServerVerifier, rustls::Error> {
        verifier_with_roots(temp, cache_dir, intermediates, RootCertStore::empty())
    }

    fn verifier_with_roots(
        temp: &TempDir,
        cache_dir: &Path,
        intermediates: bool,
        roots: RootCertStore,
    ) -> Result<ServerVerifier, rustls::Error> {
        let config_path = temp.path().join("config.toml");
        // nb. single quotes are a TOML literal string, so Windows paths survive.
        let mut config = format!(
            "cache-dir = '{}'\n[revocation]\nfetch-url = ''\n",
            cache_dir.display()
        );
        if intermediates {
            config.push_str("[intermediates]\n");
        }
        fs::write(&config_path, config).unwrap();

        ServerVerifier::new(
            Policy {
                missing_data: Outcome::Allowed,
                ..Policy::default()
            },
            Some(config_path),
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
    }

    const SERVER_NAME: &str = "server.example";
    const TYPICAL_INTERMEDIATES: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../upki-cli/tests/data/typical-intermediates"
    );
}
