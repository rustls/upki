#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

use core::error::Error as StdError;
#[cfg(target_os = "windows")]
use std::env;
use std::path::{Path, PathBuf};
use std::{fmt, fs, io};

use directories::ProjectDirs;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};

pub(crate) mod sha256;

/// Descriptions of the data that upki mirrors.
pub mod data;

/// Synchronising a local cache directory with a remote mirror.
#[cfg(feature = "__fetch")]
pub(crate) mod fetch;
#[cfg(feature = "__fetch")]
pub use fetch::FetchError;

/// Determining revocation status of publicly trusted certificates.
pub mod revocation;
use crate::revocation::RevocationConfig;

/// Fetching intermediate certificates to assist chain building.
pub mod intermediates;
use crate::intermediates::IntermediatesConfig;

/// Foreign function interface.
#[cfg(feature = "capi")]
pub mod ffi;

/// Main API for checking certificate paths.
pub struct Store {
    _config: Config,
    policy: Policy,
    revocation: Option<revocation::Store>,
}

impl Store {
    /// Create a new `Store` with the given configuration.
    pub fn new(policy: Policy, config: Config) -> Self {
        Self {
            revocation: config
                .revocation
                .as_ref()
                .map(|_| revocation::Store::from_config(&config)),
            _config: config,
            policy,
        }
    }

    /// Verify the certificate path represented by `certificates`.
    ///
    /// The first element in `certificates` **must** be the end-entity certificate.  The
    /// end-entity certificate's issuer **must** be present in any of the certificates.
    ///
    /// Note this interface **only** checks the end-entity certificate for revocation.  It does
    /// **not** check any of the certificates for validity: it assumes the caller has done any
    /// required checks before calling this interface (path building, naming validation,
    /// expiry checking, etc.).
    pub fn check_path(&self, certificates: &[CertificateDer<'_>]) -> Result<(), Error> {
        if let Some(revocation) = &self.revocation {
            revocation.check_path(certificates, &self.policy)?;
        }

        Ok(())
    }
}

/// Update the local caches by fetching new data from the network.
#[cfg(feature = "__fetch")]
pub async fn fetch(dry_run: bool, config: &Config) -> Result<(), FetchError> {
    if let Some(revocation) = &config.revocation {
        revocation
            .fetch(dry_run, &config.revocation_cache_dir())
            .await?;
    }

    intermediates::fetch(dry_run, config).await?;

    Ok(())
}

/// `upki` configuration.
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
pub struct Config {
    /// Where to store cache files.
    pub cache_dir: PathBuf,

    /// Configuration for crlite-style revocation.
    pub revocation: Option<RevocationConfig>,

    /// Configuration for intermediate preloading.
    ///
    /// This is optional, and if absent intermediates are not fetched.
    ///
    /// If the configuration section is provided but empty (ie, just `[intermediates]\n`), then it
    /// is fetched using the default URL.
    #[serde(default)]
    pub intermediates: Option<IntermediatesConfig>,
}

impl Config {
    /// Load the configuration data from a file at `path`.
    ///
    /// If no file exists at `path`, a default configuration is returned.
    pub fn from_file_or_user_default(path: &ConfigPath) -> Result<Self, Error> {
        match path {
            ConfigPath::Default(path) if path.exists() => Self::from_file(path),
            ConfigPath::Default(_) => Self::try_default(),
            ConfigPath::Specified(path) => Self::from_file(path),
        }
    }

    /// Load the configuration data from a file at `path`.
    pub fn from_file(path: &Path) -> Result<Self, Error> {
        let config_content = fs::read_to_string(path).map_err(|error| Error::FileRead {
            error,
            path: path.to_owned(),
        })?;

        toml::from_str(&config_content).map_err(|error| Error::ConfigError {
            error: Box::new(error),
            path: path.to_owned(),
        })
    }

    /// Return a sensible default configuration.
    pub fn try_default() -> Result<Self, Error> {
        let user_cache = project_dirs()?.cache_dir().to_owned();
        let cache_dir = match user_cache.exists() {
            true => user_cache,
            false => {
                let system_cache = platform::system_cache_dir()?;
                match system_cache.exists() {
                    true => system_cache,
                    false => user_cache,
                }
            }
        };

        Ok(Self {
            revocation: Some(RevocationConfig::default()),
            cache_dir,
            intermediates: None,
        })
    }

    pub(crate) fn revocation_cache_dir(&self) -> PathBuf {
        self.cache_dir.join("revocation")
    }

    pub(crate) fn intermediates_cache_dir(&self) -> PathBuf {
        self.cache_dir.join("intermediates")
    }
}

/// How the path to a configuration file was decided upon.
pub enum ConfigPath {
    /// The path was directly specified by a user.
    Specified(PathBuf),
    /// The path was determined automatically.
    Default(PathBuf),
}

impl ConfigPath {
    /// Return the path of a configuration file.
    ///
    /// If `specified` is supplied, this path is returned -- no searching is performed
    /// and this function does not return an error.
    ///
    /// This function prefers to return paths to existing files.  If no files exist
    /// according to the (platform-specific) search logic, then a suggested location
    /// is returned where a configuration file can be created if desired.
    ///
    /// This function fails for platform-specific reasons, typically if `$HOME` is not
    /// set, or another XDG environment variable is malformed.
    pub fn new(specified: Option<PathBuf>) -> Result<Self, Error> {
        if let Some(f) = specified {
            return Ok(Self::Specified(f));
        }

        // Search for an existing configuration file.
        //
        // The search order is:
        //
        // - user-specific files, following XDG
        // - a system-level file
        //
        // If no files are found, the user-specific file location is returned.
        let user = project_dirs()?
            .config_dir()
            .join(CONFIG_FILE);
        if user.exists() {
            return Ok(Self::Default(user));
        }

        let system = platform::system_config_dir()?.join(CONFIG_FILE);
        if system.exists() {
            return Ok(Self::Default(system.to_owned()));
        }

        Ok(Self::Default(user))
    }
}

impl AsRef<Path> for ConfigPath {
    fn as_ref(&self) -> &Path {
        match self {
            Self::Specified(path) => path.as_ref(),
            Self::Default(path) => path.as_ref(),
        }
    }
}

#[cfg(target_vendor = "apple")]
mod platform {
    use super::*;

    pub(super) fn system_config_dir() -> Result<PathBuf, Error> {
        Ok(PathBuf::from("/Library/Application Support").join(PREFIX))
    }

    pub(super) fn system_cache_dir() -> Result<PathBuf, Error> {
        Ok(PathBuf::from("/Library/Caches").join(BUNDLE_ID))
    }
}

#[cfg(all(unix, not(target_vendor = "apple")))]
mod platform {
    use super::*;

    pub(super) fn system_config_dir() -> Result<PathBuf, Error> {
        Ok(PathBuf::from("/etc").join(PREFIX))
    }

    pub(super) fn system_cache_dir() -> Result<PathBuf, Error> {
        Ok(PathBuf::from("/var/cache").join(PREFIX))
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;

    pub(super) fn system_config_dir() -> Result<PathBuf, Error> {
        Ok(match env::var_os("ProgramData") {
            Some(base) => PathBuf::from(base),
            None => PathBuf::from("C:\\ProgramData"),
        }
        .join(VENDOR)
        .join(PREFIX))
    }

    pub(super) fn system_cache_dir() -> Result<PathBuf, Error> {
        Ok(match env::var_os("ProgramData") {
            Some(base) => PathBuf::from(base),
            None => PathBuf::from("C:\\ProgramData"),
        }
        .join(VENDOR)
        .join(PREFIX)
        .join("cache"))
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
            missing_data: Outcome::Error,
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

    /// Yield an error.
    Error,
}

/// Errors for the upki library API.
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// Failed to decode configuration file at `path`.
    ConfigError {
        /// Underlying error.
        error: Box<dyn StdError + Send + Sync>,
        /// Path to the configuration file.
        path: PathBuf,
    },
    /// Failed to read configuration file at `path`.
    FileRead {
        /// Underlying error.
        error: io::Error,
        /// Path to the configuration file.
        path: PathBuf,
    },
    /// No cache directory could be found.
    NoCacheDirectoryFound,
    /// No configuration directory could be found.
    NoConfigDirectoryFound,
    /// The user's home directory could not be determined.
    NoValidHomeDirectory,
    /// Error from the intermediates API.
    Intermediates(intermediates::Error),
    /// Error from the revocation API.
    Revocation(revocation::Error),
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::ConfigError { error, .. } => Some(error.as_ref()),
            Self::FileRead { error, .. } => Some(error),
            Self::NoCacheDirectoryFound
            | Self::NoConfigDirectoryFound
            | Self::NoValidHomeDirectory => None,
            Self::Intermediates(err) => Some(err),
            Self::Revocation(err) => Some(err),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigError { path, .. } => {
                write!(f, "failed to parse config file at {}", path.display())
            }
            Self::FileRead { path, .. } => {
                write!(f, "failed to read config file at {}", path.display())
            }
            Self::NoCacheDirectoryFound => write!(f, "no cache directory could be found"),
            Self::NoConfigDirectoryFound => write!(f, "no configuration directory could be found"),
            Self::NoValidHomeDirectory => write!(f, "could not determine user's home directory"),
            Self::Intermediates(_) => write!(f, "intermediates error"),
            Self::Revocation(_) => write!(f, "revocation error"),
        }
    }
}

impl From<intermediates::Error> for Error {
    fn from(value: intermediates::Error) -> Self {
        Self::Intermediates(value)
    }
}

impl From<revocation::Error> for Error {
    fn from(value: revocation::Error) -> Self {
        Self::Revocation(value)
    }
}

fn project_dirs() -> Result<ProjectDirs, Error> {
    ProjectDirs::from("dev", "rustls", PREFIX).ok_or(Error::NoValidHomeDirectory)
}

#[cfg(target_vendor = "apple")]
const BUNDLE_ID: &str = "dev.rustls.upki";
#[cfg(target_os = "windows")]
const VENDOR: &str = "rustls";
const PREFIX: &str = "upki";
const CONFIG_FILE: &str = "config.toml";
