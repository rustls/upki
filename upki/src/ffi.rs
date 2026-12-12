#![allow(non_camel_case_types)]

use core::ffi::c_char;
use core::{ptr, slice};
use std::ffi::CStr;
use std::panic::catch_unwind;
use std::path::Path;

use rustls_pki_types::CertificateDer;

use crate::revocation::{self, RevocationCheckInput, RevocationStatus, Store};
use crate::{Config, ConfigPath, Error, intermediates};

/// Check the revocation status of the end-entity certificate.
///
/// `certificates[0]` must be the end-entity certificate. The `certificates`
/// array must include its issuer's certificate.
///
/// This function does not build or validate a certificate path. It does not
/// verify certificate signatures or check peer identity, validity periods,
/// name constraints, or key usage.
///
/// Before calling this function, the caller must independently validate the
/// path to a trust anchor in accordance with RFC 5280 and perform any required
/// peer identity checks. Without successful validation, the caller must not
/// use any result, including `UPKI_REVOCATION_NOT_REVOKED`, to accept a
/// connection.
///
/// Returns a `upki_result` indicating the revocation status or an error.
///
/// # Safety
///
/// - `config` must be a valid pointer returned by `upki_config_new`.
/// - `certificates` must point to `certificates_len` `upki_certificate_der` values.
/// - Each `upki_certificate_der` must have a valid `data` pointer to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn upki_check_revocation(
    config: *const upki_config,
    certificates: *const upki_certificate_der,
    certificates_len: usize,
) -> upki_result {
    catch_unwind(|| {
        if config.is_null() || certificates.is_null() {
            return upki_result::UPKI_ERR_NULL_POINTER;
        }

        let config = unsafe { &(*config).0 };
        let certificates = unsafe { slice::from_raw_parts(certificates, certificates_len) };

        let certs = certificates
            .iter()
            .map(|c| CertificateDer::from(unsafe { slice::from_raw_parts(c.data, c.len) }))
            .collect::<Vec<_>>();

        let input = match RevocationCheckInput::from_certificates(&certs) {
            Ok(input) => input,
            Err(err) => return Error::Revocation(err).into(),
        };

        let store = Store::from_config(config);
        match store.check(&input) {
            Ok(status) => match status {
                RevocationStatus::NotCoveredByRevocationData => {
                    upki_result::UPKI_REVOCATION_NOT_COVERED
                }
                RevocationStatus::CertainlyRevoked => upki_result::UPKI_REVOCATION_REVOKED,
                RevocationStatus::NotRevoked => upki_result::UPKI_REVOCATION_NOT_REVOKED,
            },
            Err(err) => Error::Revocation(err).into(),
        }
    })
    .unwrap_or(upki_result::UPKI_ERR_PANICKED)
}

/// Opaque type representing a `upki::Config`.
pub struct upki_config(Config);

/// Create a new `upki_config` by loading it from the file at `path`.
///
/// If `path` is `NULL`, the file is found by searching for a configuration
/// file in a series of places (depending on the platform.) This is
/// exposed by the `upki` command-line tool: run `upki show-config-path`
/// so see where the current configuration file is being found.
///
/// On success, writes the config pointer to `out` and returns `UPKI_OK`.
/// The caller is responsible for freeing the config with `upki_config_free`.
///
/// # Safety
///
/// - `out` must be a pointer to writable, properly-aligned storage for a pointer.
///   Returns `UPKI_ERR_NULL_POINTER` if `out` is `NULL`.
/// - `path` must be a valid pointer to a null-terminated UTF-8 string, or `NULL`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn upki_config_new(
    path: *const c_char,
    out: *mut *mut upki_config,
) -> upki_result {
    catch_unwind(|| {
        if out.is_null() {
            return upki_result::UPKI_ERR_NULL_POINTER;
        }

        let path = match path.is_null() {
            true => match ConfigPath::new(None) {
                Ok(path) => path,
                Err(e) => return e.into(),
            },
            false => {
                let path = unsafe { CStr::from_ptr(path) };
                let Ok(path) = path.to_str() else {
                    return upki_result::UPKI_ERR_CONFIG_PATH;
                };
                ConfigPath::Specified(Path::new(path).to_owned())
            }
        };

        match Config::from_file_or_user_default(&path) {
            Ok(config) => {
                unsafe { *out = Box::into_raw(Box::new(upki_config(config))) };
                upki_result::UPKI_OK
            }
            Err(err) => err.into(),
        }
    })
    .unwrap_or(upki_result::UPKI_ERR_PANICKED)
}

/// Free a `upki_config` created by `upki_config_new`.
///
/// # Safety
///
/// `config` must be a valid pointer returned by `upki_config_new`,
/// or null (in which case this is a no-op).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn upki_config_free(config: *mut upki_config) {
    if !config.is_null() {
        drop(unsafe { Box::from_raw(config) });
    }
}

/// Opaque type holding a collection of intermediate certificates.
///
/// This is immutable once created, so it may be read from several threads at once.
pub struct upki_intermediates(Vec<CertificateDer<'static>>);

/// Load the intermediate certificates from the local cache described by `config`.
///
/// These certificates are **not** trusted: they are only useful as additional candidates
/// when building a path from an end-entity certificate to a trust anchor.
///
/// On success, writes the collection pointer to `out` and returns `UPKI_OK`.
/// The caller is responsible for freeing the collection with `upki_intermediates_free`.
///
/// If intermediate preloading is not enabled in the configuration, this succeeds and
/// the collection is empty.  If it is enabled, but the cache has not been populated,
/// this returns `UPKI_ERR_INTERMEDIATES_NO_DATA`.
///
/// # Safety
///
/// - `config` must be a valid pointer returned by `upki_config_new`.
/// - `out` must be a pointer to writable, properly-aligned storage for a pointer.
///
/// Returns `UPKI_ERR_NULL_POINTER` if either is `NULL`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn upki_intermediates_load(
    config: *const upki_config,
    out: *mut *mut upki_intermediates,
) -> upki_result {
    catch_unwind(|| {
        if config.is_null() || out.is_null() {
            return upki_result::UPKI_ERR_NULL_POINTER;
        }

        let config = unsafe { &(*config).0 };
        match intermediates::load(config) {
            Ok(certs) => {
                unsafe { *out = Box::into_raw(Box::new(upki_intermediates(certs))) };
                upki_result::UPKI_OK
            }
            Err(err) => Error::Intermediates(err).into(),
        }
    })
    .unwrap_or(upki_result::UPKI_ERR_PANICKED)
}

/// Return the number of certificates in `intermediates`.
///
/// # Safety
///
/// `intermediates` must be a valid pointer returned by `upki_intermediates_load`,
/// or null (in which case this returns zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn upki_intermediates_len(intermediates: *const upki_intermediates) -> usize {
    match intermediates.is_null() {
        true => 0,
        false => unsafe { &(*intermediates).0 }.len(),
    }
}

/// Borrow the certificate at `index` in `intermediates`.
///
/// Valid values of `index` are zero up to (but not including) the value returned by
/// `upki_intermediates_len`.  For any other `index`, the returned `data` is `NULL` and
/// `len` is zero.
///
/// The returned `data` points into `intermediates`: it must not be freed, and must not
/// be used after `upki_intermediates_free` is called on `intermediates`.
///
/// # Safety
///
/// `intermediates` must be a valid pointer returned by `upki_intermediates_load`,
/// or null (in which case the returned `data` is `NULL` and `len` is zero).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn upki_intermediates_get(
    intermediates: *const upki_intermediates,
    index: usize,
) -> upki_certificate_der {
    let cert = match intermediates.is_null() {
        true => None,
        false => unsafe { &(*intermediates).0 }.get(index),
    };

    match cert {
        Some(cert) => upki_certificate_der {
            data: cert.as_ptr(),
            len: cert.len(),
        },
        None => upki_certificate_der {
            data: ptr::null(),
            len: 0,
        },
    }
}

/// Free a `upki_intermediates` created by `upki_intermediates_load`.
///
/// # Safety
///
/// `intermediates` must be a valid pointer returned by `upki_intermediates_load`,
/// or null (in which case this is a no-op).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn upki_intermediates_free(intermediates: *mut upki_intermediates) {
    if !intermediates.is_null() {
        drop(unsafe { Box::from_raw(intermediates) });
    }
}

/// A DER-encoded certificate.
#[repr(C)]
pub struct upki_certificate_der {
    /// Pointer to the DER-encoded certificate data.
    pub data: *const u8,
    /// Length of the certificate data in bytes.
    pub len: usize,
}

/// Result type for upki C API functions.
///
/// Values 0-15 indicate success (with specific status information).
/// Values 16 and above indicate errors.
#[non_exhaustive]
#[repr(C)]
#[derive(Clone, Copy)]
pub enum upki_result {
    /// Operation succeeded.
    UPKI_OK = 0,
    /// The certificate is not covered by the revocation data.
    UPKI_REVOCATION_NOT_COVERED = 1,
    /// The certificate has been revoked.
    UPKI_REVOCATION_REVOKED = 2,
    /// The certificate is not revoked.
    UPKI_REVOCATION_NOT_REVOKED = 3,

    /// A null pointer was passed where a valid pointer was required.
    UPKI_ERR_NULL_POINTER = 16,
    /// The config path is not valid UTF-8.
    UPKI_ERR_CONFIG_PATH = 17,
    /// An unknown error variant was added to the library.
    UPKI_ERR_UNKNOWN = 18,
    /// An unexpected panic occurred in the library.
    UPKI_ERR_PANICKED = 19,

    // Errors from upki::Error
    /// Failed to decode configuration file.
    UPKI_ERR_CONFIG_DECODE = 32,
    /// Failed to read configuration file.
    UPKI_ERR_CONFIG_READ = 33,
    /// No cache directory could be found.
    UPKI_ERR_NO_CACHE_DIR = 34,
    /// No configuration directory could be found.
    UPKI_ERR_NO_CONFIG_DIR = 35,
    /// The user's home directory could not be determined.
    UPKI_ERR_NO_HOME_DIR = 36,

    // Errors from upki::revocation::Error
    /// Failed to decode a file.
    UPKI_ERR_REVOCATION_FILE_DECODE = 64,
    /// Failed to read a file.
    UPKI_ERR_REVOCATION_FILE_READ = 65,
    /// Invalid base64 encoding.
    UPKI_ERR_REVOCATION_INVALID_BASE64 = 66,
    /// The end-entity certificate was invalid.
    UPKI_ERR_REVOCATION_INVALID_END_ENTITY_CERT = 67,
    /// An intermediate certificate was invalid.
    UPKI_ERR_REVOCATION_INVALID_INTERMEDIATE_CERT = 68,
    /// A base64-decoded value did not have the expected length.
    UPKI_ERR_REVOCATION_INVALID_LENGTH = 69,
    /// Invalid SCT encoding.
    UPKI_ERR_REVOCATION_INVALID_SCT_ENCODING = 70,
    /// An SCT in the end-entity certificate could not be parsed.
    UPKI_ERR_REVOCATION_INVALID_SCT_IN_CERT = 71,
    /// A timestamp could not be parsed.
    UPKI_ERR_REVOCATION_INVALID_TIMESTAMP = 72,
    /// No issuer found for the end-entity certificate.
    UPKI_ERR_REVOCATION_NO_ISSUER = 73,
    /// Certificate chain must contain at least 2 certificates.
    UPKI_ERR_REVOCATION_TOO_FEW_CERTS = 74,
    /// Failed to decode the index file.
    UPKI_ERR_REVOCATION_INDEX_DECODE = 75,
    /// No revocation data is present in the cache.
    UPKI_ERR_REVOCATION_NO_DATA = 76,
    /// No SCTs were found in the end-entity certificate.
    UPKI_ERR_REVOCATION_NO_SCTS = 77,

    // Errors from upki::intermediates::Error
    /// Failed to decode an intermediates file.
    UPKI_ERR_INTERMEDIATES_FILE_DECODE = 96,
    /// Failed to read an intermediates file or directory.
    UPKI_ERR_INTERMEDIATES_FILE_READ = 97,
    /// No intermediates are present in the cache.
    UPKI_ERR_INTERMEDIATES_NO_DATA = 98,
}

impl upki_result {
    /// Convert an error into a static C string
    pub const fn c_str(&self) -> &'static CStr {
        match self {
            Self::UPKI_OK => c"operation succeeded",
            Self::UPKI_REVOCATION_NOT_COVERED => {
                c"the certificate is not covered by the revocation data"
            }
            Self::UPKI_REVOCATION_REVOKED => c"the certificate has been revoked",
            Self::UPKI_REVOCATION_NOT_REVOKED => c"the certificate is not revoked",
            Self::UPKI_ERR_NULL_POINTER => {
                c"a null pointer was passed where a valid pointer was required"
            }
            Self::UPKI_ERR_CONFIG_PATH => c"the config path is not valid utf-8",
            Self::UPKI_ERR_UNKNOWN => c"an unknown error variant was added to the library",
            Self::UPKI_ERR_PANICKED => c"an unexpected panic occurred in the library",
            Self::UPKI_ERR_CONFIG_DECODE => c"failed to decode configuration file",
            Self::UPKI_ERR_CONFIG_READ => c"failed to read configuration file",
            Self::UPKI_ERR_NO_CACHE_DIR => c"no cache directory could be found",
            Self::UPKI_ERR_NO_CONFIG_DIR => c"no configuration directory could be found",
            Self::UPKI_ERR_NO_HOME_DIR => c"the user's home directory could not be determined",
            Self::UPKI_ERR_REVOCATION_FILE_DECODE => c"failed to decode a file",
            Self::UPKI_ERR_REVOCATION_FILE_READ => c"failed to read a file",
            Self::UPKI_ERR_REVOCATION_INVALID_BASE64 => c"invalid base64 encoding",
            Self::UPKI_ERR_REVOCATION_INVALID_END_ENTITY_CERT => {
                c"the end-entity certificate was invalid"
            }
            Self::UPKI_ERR_REVOCATION_INVALID_INTERMEDIATE_CERT => {
                c"an intermediate certificate was invalid"
            }
            Self::UPKI_ERR_REVOCATION_INVALID_LENGTH => {
                c"a base64-decoded value did not have the expected length"
            }
            Self::UPKI_ERR_REVOCATION_INVALID_SCT_ENCODING => c"invalid sct encoding",
            Self::UPKI_ERR_REVOCATION_INVALID_SCT_IN_CERT => {
                c"an sct in the end-entity certificate could not be parsed"
            }
            Self::UPKI_ERR_REVOCATION_INVALID_TIMESTAMP => c"a timestamp could not be parsed",
            Self::UPKI_ERR_REVOCATION_NO_ISSUER => {
                c"no issuer found for the end-entity certificate"
            }
            Self::UPKI_ERR_REVOCATION_TOO_FEW_CERTS => {
                c"certificate chain must contain at least 2 certificates"
            }
            Self::UPKI_ERR_REVOCATION_INDEX_DECODE => c"failed to decode the index file",
            Self::UPKI_ERR_REVOCATION_NO_DATA => c"no revocation data is present in the cache",
            Self::UPKI_ERR_REVOCATION_NO_SCTS => {
                c"no SCTs were found in the end-entity certificate"
            }
            Self::UPKI_ERR_INTERMEDIATES_FILE_DECODE => c"failed to decode an intermediates file",
            Self::UPKI_ERR_INTERMEDIATES_FILE_READ => {
                c"failed to read an intermediates file or directory"
            }
            Self::UPKI_ERR_INTERMEDIATES_NO_DATA => c"no intermediates are present in the cache",
        }
    }

    /// All known error values.
    pub const ALL: &[Self] = &[
        Self::UPKI_OK,
        Self::UPKI_REVOCATION_NOT_COVERED,
        Self::UPKI_REVOCATION_REVOKED,
        Self::UPKI_REVOCATION_NOT_REVOKED,
        Self::UPKI_ERR_NULL_POINTER,
        Self::UPKI_ERR_CONFIG_PATH,
        Self::UPKI_ERR_UNKNOWN,
        Self::UPKI_ERR_PANICKED,
        Self::UPKI_ERR_CONFIG_DECODE,
        Self::UPKI_ERR_CONFIG_READ,
        Self::UPKI_ERR_NO_CACHE_DIR,
        Self::UPKI_ERR_NO_CONFIG_DIR,
        Self::UPKI_ERR_NO_HOME_DIR,
        Self::UPKI_ERR_REVOCATION_FILE_DECODE,
        Self::UPKI_ERR_REVOCATION_FILE_READ,
        Self::UPKI_ERR_REVOCATION_INVALID_BASE64,
        Self::UPKI_ERR_REVOCATION_INVALID_END_ENTITY_CERT,
        Self::UPKI_ERR_REVOCATION_INVALID_INTERMEDIATE_CERT,
        Self::UPKI_ERR_REVOCATION_INVALID_LENGTH,
        Self::UPKI_ERR_REVOCATION_INVALID_SCT_ENCODING,
        Self::UPKI_ERR_REVOCATION_INVALID_SCT_IN_CERT,
        Self::UPKI_ERR_REVOCATION_INVALID_TIMESTAMP,
        Self::UPKI_ERR_REVOCATION_NO_ISSUER,
        Self::UPKI_ERR_REVOCATION_TOO_FEW_CERTS,
        Self::UPKI_ERR_REVOCATION_INDEX_DECODE,
        Self::UPKI_ERR_REVOCATION_NO_DATA,
        Self::UPKI_ERR_INTERMEDIATES_FILE_DECODE,
        Self::UPKI_ERR_INTERMEDIATES_FILE_READ,
        Self::UPKI_ERR_INTERMEDIATES_NO_DATA,
    ];
}

impl From<Error> for upki_result {
    fn from(err: Error) -> Self {
        match err {
            Error::ConfigError { .. } => Self::UPKI_ERR_CONFIG_DECODE,
            Error::FileRead { .. } => Self::UPKI_ERR_CONFIG_READ,
            Error::NoCacheDirectoryFound => Self::UPKI_ERR_NO_CACHE_DIR,
            Error::NoConfigDirectoryFound => Self::UPKI_ERR_NO_CONFIG_DIR,
            Error::NoValidHomeDirectory => Self::UPKI_ERR_NO_HOME_DIR,
            Error::Intermediates(intermediates::Error::FileDecode { .. }) => {
                Self::UPKI_ERR_INTERMEDIATES_FILE_DECODE
            }
            Error::Intermediates(intermediates::Error::FileRead { .. }) => {
                Self::UPKI_ERR_INTERMEDIATES_FILE_READ
            }
            Error::Intermediates(intermediates::Error::NoData { .. }) => {
                Self::UPKI_ERR_INTERMEDIATES_NO_DATA
            }
            Error::Revocation(revocation::Error::CertainlyRevoked) => Self::UPKI_REVOCATION_REVOKED,
            Error::Revocation(revocation::Error::FileDecode { .. }) => {
                Self::UPKI_ERR_REVOCATION_FILE_DECODE
            }
            Error::Revocation(revocation::Error::FileRead { .. }) => {
                Self::UPKI_ERR_REVOCATION_FILE_READ
            }
            Error::Revocation(revocation::Error::FilenameTooLong { .. }) => Self::UPKI_ERR_UNKNOWN,
            Error::Revocation(revocation::Error::InvalidBase64 { .. }) => {
                Self::UPKI_ERR_REVOCATION_INVALID_BASE64
            }
            Error::Revocation(revocation::Error::InvalidEndEntityCertificate(_)) => {
                Self::UPKI_ERR_REVOCATION_INVALID_END_ENTITY_CERT
            }
            Error::Revocation(revocation::Error::InvalidIntermediateCertificate { .. }) => {
                Self::UPKI_ERR_REVOCATION_INVALID_INTERMEDIATE_CERT
            }
            Error::Revocation(revocation::Error::InvalidLength { .. }) => {
                Self::UPKI_ERR_REVOCATION_INVALID_LENGTH
            }
            Error::Revocation(revocation::Error::InvalidSctEncoding) => {
                Self::UPKI_ERR_REVOCATION_INVALID_SCT_ENCODING
            }
            Error::Revocation(revocation::Error::InvalidSctInCertificate(_)) => {
                Self::UPKI_ERR_REVOCATION_INVALID_SCT_IN_CERT
            }
            Error::Revocation(revocation::Error::InvalidTimestamp { .. }) => {
                Self::UPKI_ERR_REVOCATION_INVALID_TIMESTAMP
            }
            Error::Revocation(revocation::Error::NoIssuer) => Self::UPKI_ERR_REVOCATION_NO_ISSUER,
            Error::Revocation(revocation::Error::NoScts) => Self::UPKI_ERR_REVOCATION_NO_SCTS,
            Error::Revocation(revocation::Error::TooFewCertificates) => {
                Self::UPKI_ERR_REVOCATION_TOO_FEW_CERTS
            }
            Error::Revocation(revocation::Error::IndexDecode(_)) => {
                Self::UPKI_ERR_REVOCATION_INDEX_DECODE
            }
            Error::Revocation(revocation::Error::NoData { .. }) => {
                Self::UPKI_ERR_REVOCATION_NO_DATA
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn intermediates_load_typical() {
        let typical = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../upki-cli/tests/data/typical-intermediates");
        let (_temp, config) = config(&typical, true);
        let expected = intermediates::load(unsafe { &(*config).0 }).unwrap();
        assert_eq!(expected.len(), 3);

        let mut loaded = ptr::null_mut();
        let result = unsafe { upki_intermediates_load(config, &mut loaded) };
        assert!(matches!(result, upki_result::UPKI_OK));
        assert!(!loaded.is_null());
        // the collection does not borrow from the configuration
        unsafe { upki_config_free(config) };

        assert_eq!(unsafe { upki_intermediates_len(loaded) }, 3);
        for (index, expected) in expected.iter().enumerate() {
            let cert = unsafe { upki_intermediates_get(loaded, index) };
            assert_eq!(
                unsafe { slice::from_raw_parts(cert.data, cert.len) },
                expected.as_ref()
            );
        }

        for index in [3, usize::MAX] {
            let cert = unsafe { upki_intermediates_get(loaded, index) };
            assert!(cert.data.is_null());
            assert_eq!(cert.len, 0);
        }

        unsafe { upki_intermediates_free(loaded) };
    }

    #[test]
    fn intermediates_load_when_disabled() {
        let typical = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../upki-cli/tests/data/typical-intermediates");
        let (_temp, config) = config(&typical, false);

        let mut loaded = ptr::null_mut();
        let result = unsafe { upki_intermediates_load(config, &mut loaded) };
        assert!(matches!(result, upki_result::UPKI_OK));
        assert_eq!(unsafe { upki_intermediates_len(loaded) }, 0);
        assert!(
            unsafe { upki_intermediates_get(loaded, 0) }
                .data
                .is_null()
        );

        unsafe {
            upki_intermediates_free(loaded);
            upki_config_free(config);
        }
    }

    #[test]
    fn intermediates_load_errors() {
        let empty = TempDir::new().unwrap();
        let (_temp, config) = config(empty.path(), true);

        let mut loaded = ptr::null_mut();
        let result = unsafe { upki_intermediates_load(config, &mut loaded) };
        assert!(matches!(
            result,
            upki_result::UPKI_ERR_INTERMEDIATES_NO_DATA
        ));
        assert!(loaded.is_null());

        let cache = empty.path().join("intermediates");
        fs::create_dir(&cache).unwrap();
        fs::write(
            cache.join("00.pem"),
            b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let result = unsafe { upki_intermediates_load(config, &mut loaded) };
        assert!(matches!(
            result,
            upki_result::UPKI_ERR_INTERMEDIATES_FILE_DECODE
        ));
        assert!(loaded.is_null());

        unsafe { upki_config_free(config) };
    }

    #[test]
    fn intermediates_null_pointers() {
        let empty = TempDir::new().unwrap();
        let (_temp, config) = config(empty.path(), false);

        let mut loaded = ptr::null_mut();
        assert!(matches!(
            unsafe { upki_intermediates_load(ptr::null(), &mut loaded) },
            upki_result::UPKI_ERR_NULL_POINTER
        ));
        assert!(matches!(
            unsafe { upki_intermediates_load(config, ptr::null_mut()) },
            upki_result::UPKI_ERR_NULL_POINTER
        ));
        assert!(loaded.is_null());

        assert_eq!(unsafe { upki_intermediates_len(ptr::null()) }, 0);
        let cert = unsafe { upki_intermediates_get(ptr::null(), 0) };
        assert!(cert.data.is_null());
        assert_eq!(cert.len, 0);

        unsafe {
            upki_intermediates_free(ptr::null_mut());
            upki_config_free(config);
        }
    }

    /// Load a configuration which uses `cache_dir`, via the FFI.
    ///
    /// The returned `TempDir` holds the configuration file.
    fn config(cache_dir: &Path, intermediates: bool) -> (TempDir, *mut upki_config) {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("config.toml");
        // nb. single quotes are a TOML literal string, so Windows paths survive.
        let mut toml = format!(
            "cache-dir = '{}'\n[revocation]\nfetch-url = ''\n",
            cache_dir.display()
        );
        if intermediates {
            toml.push_str("[intermediates]\n");
        }
        fs::write(&path, toml).unwrap();

        let path = CString::new(path.to_str().unwrap()).unwrap();
        let mut config = ptr::null_mut();
        let result = unsafe { upki_config_new(path.as_ptr(), &mut config) };
        assert!(matches!(result, upki_result::UPKI_OK));
        (temp, config)
    }
}
