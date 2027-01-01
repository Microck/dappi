use std::fmt;
use std::io;

#[cfg(feature = "detect-pm")]
use crate::detect::InstallMethod;

/// All failure modes returned by `dappi`.
#[derive(Debug)]
pub enum Error {
    InvalidConfig(String),
    #[cfg(feature = "detect-pm")]
    ManagedInstall(InstallMethod),
    TransportUnavailable(&'static str),
    Http {
        status: u16,
        url: String,
    },
    Network(String),
    RedirectBlocked(String),
    SizeExceeded {
        limit: u64,
        actual: u64,
    },
    InvalidManifest(String),
    Signature(String),
    ChecksumMismatch {
        expected: String,
        actual: String,
    },
    AssetMissing(String),
    AlreadyInProgress,
    UnsupportedPlatform(String),
    CodeSign(String),
    Io {
        context: &'static str,
        source: io::Error,
    },
    ProcessFailed {
        program: &'static str,
        detail: String,
    },
}

impl Error {
    pub(crate) fn io(context: &'static str, source: io::Error) -> Self {
        Self::Io { context, source }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid update configuration: {msg}"),
            #[cfg(feature = "detect-pm")]
            Self::ManagedInstall(method) => match method.manager_name() {
                Some(name) => write!(f, "this installation is managed by {name}"),
                None => write!(f, "automatic updates are disabled for this installation"),
            },
            Self::TransportUnavailable(msg) => write!(f, "update transport unavailable: {msg}"),
            Self::Http { status, url } => write!(f, "update server returned HTTP {status} for {url}"),
            Self::Network(msg) => write!(f, "network error: {msg}"),
            Self::RedirectBlocked(msg) => write!(f, "blocked redirect: {msg}"),
            Self::SizeExceeded { limit, actual } => {
                write!(f, "payload size {actual} bytes exceeded limit of {limit} bytes")
            }
            Self::InvalidManifest(msg) => write!(f, "invalid release manifest: {msg}"),
            Self::Signature(msg) => write!(f, "signature verification failed: {msg}"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "SHA-256 mismatch (expected {expected}, got {actual})")
            }
            Self::AssetMissing(name) => write!(f, "release does not include asset {name}"),
            Self::AlreadyInProgress => write!(f, "an update is already in progress"),
            Self::UnsupportedPlatform(msg) => write!(f, "unsupported update target: {msg}"),
            Self::CodeSign(msg) => write!(f, "code signature check failed: {msg}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
            Self::ProcessFailed { program, detail } => write!(f, "{program} failed: {detail}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
