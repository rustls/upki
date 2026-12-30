use core::error::Error as StdError;
use core::fmt;
#[cfg(feature = "__fetch")]
use core::iter;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::{fs, io};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::{self, PemObject};
use serde::{Deserialize, Serialize};
#[cfg(feature = "__fetch")]
use tracing::info;

use crate::Config;
#[cfg(feature = "__fetch")]
use crate::FetchError;
#[cfg(feature = "__fetch")]
use crate::data::Manifest;
#[cfg(feature = "__fetch")]
use crate::fetch::{FetchContext, Plan};

/// Details about intermediate preloading.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, default)]
#[non_exhaustive]
pub struct IntermediatesConfig {
    /// Where to fetch intermediate certificates.
    pub fetch_url: String,
}

impl Default for IntermediatesConfig {
    fn default() -> Self {
        Self {
            fetch_url: "https://upki.rustls.dev/intermediates/".into(),
        }
    }
}

/// Load the intermediate certificates from the local cache.
///
/// These certificates are **not** trusted: they are only useful as additional candidates
/// when building a path from an end-entity certificate to a trust anchor, for servers that
/// do not send needed intermediate certificates.
///
/// If intermediate preloading is not enabled in `config`, this returns an empty collection.
/// If it is enabled but the cache has not been populated, this returns [`Error::NoData`].
///
/// This performs significant disk IO so call sparingly and keep the result over
/// many verifications. It does not perform network IO.
pub fn load(config: &Config) -> Result<Vec<CertificateDer<'static>>, Error> {
    if config.intermediates.is_none() {
        return Ok(Vec::new());
    }

    let cache_dir = config.intermediates_cache_dir();
    let entries = match fs::read_dir(&cache_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(Error::NoData { path: cache_dir });
        }
        Err(error) => {
            return Err(Error::FileRead {
                error,
                path: cache_dir,
            });
        }
    };

    // nb. a sorted collection, so the output does not depend on directory order.
    let mut paths = BTreeSet::new();
    for entry in entries {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(error) => {
                return Err(Error::FileRead {
                    error,
                    path: cache_dir,
                });
            }
        };

        if path
            .extension()
            .is_some_and(|ext| ext == PEM_EXTENSION)
        {
            paths.insert(path);
        }
    }

    let mut certs = Vec::new();
    for path in paths {
        let iter = match CertificateDer::pem_file_iter(&path) {
            Ok(iter) => iter,
            Err(error) => return Err(Error::from_pem(error, path)),
        };

        for cert in iter {
            match cert {
                Ok(cert) => certs.push(cert),
                Err(error) => return Err(Error::from_pem(error, path)),
            }
        }
    }

    Ok(certs)
}

/// Update the local intermediates cache by fetching updates over the network.
///
/// `dry_run` means this call fetches the new manifest, but does not fetch any
/// required files; but the necessary files are printed to stdout.
#[cfg(feature = "__fetch")]
pub(crate) async fn fetch(dry_run: bool, config: &Config) -> Result<(), FetchError> {
    let Some(IntermediatesConfig { fetch_url }) = &config.intermediates else {
        return Ok(());
    };

    let cache_dir = config.intermediates_cache_dir();
    info!("fetching intermediates from {fetch_url} into {cache_dir:?}...",);

    FetchContext {
        cache_dir: &cache_dir,
        fetch_url,
        managed_extensions: MANAGED_EXTENSIONS,
        post_process: None,
    }
    .fetch(dry_run)
    .await
}

/// Verify the current contents of the intermediates cache against its manifest.
///
/// This does nothing if intermediate fetching is not enabled.
///
/// This performs disk IO but does not perform network IO.
#[cfg(feature = "__fetch")]
pub fn verify(config: &Config) -> Result<(), FetchError> {
    if config.intermediates.is_none() {
        return Ok(());
    }

    let cache_dir = config.intermediates_cache_dir();
    let manifest = Manifest::from_cache(&cache_dir)?;
    manifest.introduce()?;
    let plan = Plan::construct(
        &manifest,
        None::<iter::Empty<&str>>,
        &FetchContext {
            cache_dir: &cache_dir,
            fetch_url: "https://.../",
            managed_extensions: MANAGED_EXTENSIONS,
            post_process: None,
        },
    )?;
    match plan.download_bytes() {
        0 => Ok(()),
        bytes => Err(FetchError::Outdated(bytes)),
    }
}

/// Errors for the intermediates API.
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// Failed to decode a file.
    FileDecode {
        /// Underlying error.
        error: Box<dyn StdError + Send + Sync>,
        /// Path to the file.
        path: PathBuf,
    },
    /// Failed to read a file or directory.
    FileRead {
        /// Underlying error.
        error: io::Error,
        /// Path to the file or directory.
        path: PathBuf,
    },
    /// Intermediate preloading is enabled, but the cache directory does not exist.
    NoData {
        /// Path to the missing cache directory.
        path: PathBuf,
    },
}

impl Error {
    /// Convert a failure to read PEM from the file at `path`.
    fn from_pem(error: pem::Error, path: PathBuf) -> Self {
        match error {
            pem::Error::Io(error) => Self::FileRead { error, path },
            error => Self::FileDecode {
                error: Box::new(error),
                path,
            },
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::FileDecode { error, .. } => Some(error.as_ref()),
            Self::FileRead { error, .. } => Some(error),
            Self::NoData { .. } => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileDecode { path, .. } => write!(f, "cannot decode {}", path.display()),
            Self::FileRead { path, .. } => write!(f, "cannot read {}", path.display()),
            Self::NoData { path } => {
                write!(f, "no intermediates found at {}", path.display())
            }
        }
    }
}

#[cfg(feature = "__fetch")]
const MANAGED_EXTENSIONS: &[&str] = &[PEM_EXTENSION];
const PEM_EXTENSION: &str = "pem";

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::revocation::RevocationConfig;
    use crate::sha256;

    #[test]
    fn load_typical() {
        let certs = load(&config(
            "../upki-cli/tests/data/typical-intermediates/",
            true,
        ))
        .unwrap();

        // in filename order: 01.pem, 02.pem, ff.pem
        let hashes = certs
            .iter()
            .map(|cert| hex::encode(sha256::Digest::from(&[cert.as_ref()][..]).0))
            .collect::<Vec<_>>();
        assert_eq!(
            hashes,
            [
                "018f6b363b543a4399448a1ebab9250ebfd0720016b0b411fc86f7e7366c6782",
                "02918b3cf1c362a12b07de08e61c886693b4ce5c83ffa46936cb50fb9057b3ff",
                "ff93c10d46b63242394b8891c398a156d20b81f0b918ee52eb9f539126c80d97",
            ]
        );

        for cert in &certs {
            webpki::EndEntityCert::try_from(cert).unwrap();
        }
    }

    #[test]
    fn load_when_disabled() {
        // even though the data is present
        let certs = load(&config(
            "../upki-cli/tests/data/typical-intermediates/",
            false,
        ))
        .unwrap();
        assert!(certs.is_empty());
    }

    #[test]
    fn load_missing_dir() {
        let dir = tempfile::tempdir().unwrap();
        let err = load(&config(dir.path(), true)).unwrap_err();
        assert!(
            matches!(&err, Error::NoData { path } if path == &dir.path().join("intermediates")),
            "unexpected error {err:?}"
        );
    }

    #[test]
    fn load_ignores_other_files() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("intermediates");
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join("manifest.json"), b"{}").unwrap();
        fs::write(cache.join("README"), b"hello").unwrap();

        let certs = load(&config(dir.path(), true)).unwrap();
        assert!(certs.is_empty());
    }

    #[test]
    fn load_several_certs_per_file() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("intermediates");
        fs::create_dir(&cache).unwrap();

        let source = Path::new("../upki-cli/tests/data/typical-intermediates/intermediates/");
        let mut both = fs::read(source.join("ff.pem")).unwrap();
        both.extend(fs::read(source.join("01.pem")).unwrap());
        fs::write(cache.join("00.pem"), both).unwrap();

        let certs = load(&config(dir.path(), true)).unwrap();
        let expected = load(&config(
            "../upki-cli/tests/data/typical-intermediates/",
            true,
        ))
        .unwrap();
        assert_eq!(certs, [expected[2].clone(), expected[0].clone()]);
    }

    #[test]
    fn load_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("intermediates");
        fs::create_dir(&cache).unwrap();
        let bad = cache.join("00.pem");
        fs::write(
            &bad,
            b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let err = load(&config(dir.path(), true)).unwrap_err();
        assert!(
            matches!(&err, Error::FileDecode { path, .. } if path == &bad),
            "unexpected error {err:?}"
        );
    }

    fn config(cache_dir: impl AsRef<Path>, enabled: bool) -> Config {
        Config {
            cache_dir: cache_dir.as_ref().to_owned(),
            revocation: Some(RevocationConfig::default()),
            intermediates: enabled.then(IntermediatesConfig::default),
        }
    }
}
